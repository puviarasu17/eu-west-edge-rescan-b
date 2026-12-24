#!/usr/bin/env python3
"""R47 edge endpoint survey: HTTP:80 + TLS:443 dual probe over a shard of AWS prefixes.

Differences vs R34/R36:
- low per-port concurrency (default 180) and long timeout (default 8.0s) to catch slow TLS hosts
- per-/24 block stats log (blocks-<shard>.jsonl) for sparse-block accounting
- in-process positive control (nawe ALB 63.33.136.117 / 52.18.10.237, expect *.naewe.com DER)
- DER regex rb"finrax|naewe|nawe(?![a-z])"
"""
import argparse, asyncio, hashlib, ipaddress, json, os, re, socket, ssl, struct, sys, time

HOST = "api.finrax.com"
ORIGIN = "https://dashboard.finrax.com"
REQ = (
    "GET /v1/brands/dashboard HTTP/1.1\r\n"
    "Host: api.finrax.com\r\n"
    "Origin: https://dashboard.finrax.com\r\n"
    "Accept: application/json, text/plain, */*\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
    "Connection: close\r\n\r\n"
).encode()
LINGER = struct.pack("ii", 1, 0)
CERT_RE = re.compile(rb"finrax|naewe|nawe(?![a-z])")
CAL_CIDRS = [
    "63.33.136.0/24",   # nawe ALB 63.33.136.117 (ACM *.naewe.com) - positive control
    "52.18.10.0/24",    # nawe ALB 52.18.10.237 - positive control
    "52.214.51.0/24",   # Cloudflare edge 52.214.51.181 (finrax cert)
    "52.214.104.0/24",  # old Finrax ALB 52.214.104.3 (now reused)
    "52.30.103.0/24",   # CF Origin *.finrax.com ALB 52.30.103.102 (503)
    "52.49.156.0/24",   # CF Origin *.finrax.com ALB 52.49.156.235 (503)
    "108.132.148.0/24", # old Finrax ALB 108.132.148.112
    "108.132.187.0/24", # old Finrax ALB 108.132.187.60
    "108.132.1.0/24",   # Netlify 108.132.1.77 (CF Origin cert)
    "108.132.245.0/24", # CloudFront edge 108.132.245.228
]
CONTROLS = ["63.33.136.117", "52.18.10.237"]


def log(*a):
    print(*a, flush=True)


def _units_of(prefixes):
    units = []
    for p in prefixes:
        net = ipaddress.ip_network(p, strict=False)
        if net.prefixlen >= 24:
            units.append(net)
        else:
            units.extend(net.subnets(new_prefix=24))
    return units


def build_units(plan, path, groups):
    if plan == "cal":
        units = _units_of(CAL_CIDRS)
    else:
        prefixes = [l.strip() for l in open(path) if l.strip() and not l.startswith("#")]
        units = _units_of(prefixes)
    units = sorted(set(units), key=lambda n: int(n.network_address))
    if groups > 1:
        # contiguous chunk by sorted unit index for batch partitioning
        k = int(os.environ.get("GROUP_IDX", "0"))
        n = len(units)
        lo = n * k // groups
        hi = n * (k + 1) // groups
        units = units[lo:hi]
    return units


def cert_strings(der):
    out = []
    for s in re.findall(rb"[ -~]{5,90}", der):
        sl = s.lower()
        if any(x in sl for x in (b"finrax", b"nawe", b"cloudflare", b"amazon", b"let's", b"digicert",
                                 b"google", b"globalsign", b"sectigo", b"comodo", b"zero ssl",
                                 b"netlify", b"*.", b".com", b".org", b".net", b".io", b"inc.", b"trust")):
            out.append(s.decode("latin1"))
        if len(out) >= 40:
            break
    return out


def first_line(data):
    return data.split(b"\r\n", 1)[0][:120].decode("latin1", "replace")


def parse_hdrs(data):
    head = data.split(b"\r\n\r\n", 1)[0]
    h = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            h[k.strip().lower().decode("latin1", "replace")] = v.strip()[:240].decode("latin1", "replace")
    return h


async def read_resp(reader, timeout):
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while len(buf) < 16384:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(4096), rem)
        except Exception:
            break
        if not chunk:
            break
        buf += chunk
        low = bytes(buf).lower()
        if b"finrax_lt" in low:
            break
        if b"\r\n\r\n" in buf and len(buf) > 1536:
            break
    return bytes(buf)


async def probe_port(ip, port, sem, timeout, ctx, read_timeout=2.0):
    async with sem:
        writer = None
        der = b""
        data = b""
        try:
            if port == 443:
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, 443, ssl=ctx, server_hostname=HOST), timeout)
                except ssl.SSLError:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, 443, ssl=ctx, server_hostname=None), min(1.0, timeout))
                sslobj = writer.get_extra_info("ssl_object")
                if sslobj is not None:
                    der = sslobj.getpeercert(binary_form=True) or b""
            else:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, 80), timeout)
            writer.write(REQ)
            try:
                await asyncio.wait_for(writer.drain(), 0.5)
            except Exception:
                pass
            data = await read_resp(reader, min(timeout, read_timeout))
        except Exception:
            pass
        finally:
            if writer is not None:
                try:
                    sock = writer.get_extra_info("socket")
                    if sock is not None:
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER)
                except Exception:
                    pass
                try:
                    writer.close()
                except Exception:
                    pass
        return der, data


def classify(ip, port, der, data):
    low = data.lower()
    dl = der.lower()
    cert_hit = bool(der) and bool(CERT_RE.search(dl))
    brand_hit = b"finrax_lt" in low
    if port == 80:
        al503 = (b"awselb" in low) and (b" 503" in low.split(b"\r\n", 1)[0])
        if not (brand_hit or al503):
            return None
        kind = "http80" if brand_hit else "http80_503"
        if not data:
            return None
    else:
        if not (cert_hit or brand_hit):
            return None
        kind = "tls443"
    line = first_line(data)
    h = parse_hdrs(data) if data else {}
    body = data.split(b"\r\n\r\n", 1)[1][:300] if b"\r\n\r\n" in data else b""
    rec = {
        "ip": ip, "port": port, "kind": kind,
        "status": line,
        "server": h.get("server", ""),
        "location": h.get("location", ""),
        "hdr": {k: v for k, v in h.items() if k in ("x-cache", "via", "x-amz-cf-pop", "x-amz-cf-id",
                                                     "x-amz-rid", "cf-ray", "x-envoy-upstream-service-time",
                                                     "content-type", "content-length", "date")},
        "body": body.decode("latin1", "replace").strip()[:260],
        "cert_hit": cert_hit, "brand_hit": brand_hit,
    }
    if der:
        rec["cert_sha256"] = hashlib.sha256(der).hexdigest()[:16]
        rec["cert_len"] = len(der)
        if cert_hit:
            rec["cert_strings"] = cert_strings(der)
    return rec


async def selfcheck(ctx, conc, timeout):
    """In-process positive control: both nawe ALBs must return a *.naewe.com DER."""
    sem = asyncio.Semaphore(conc)
    ok = []
    for attempt in range(3):
        res = []
        for ip in CONTROLS:
            der, data = await probe_port(ip, 443, sem, timeout, ctx, 3.0)
            res.append((ip, bool(der) and bool(CERT_RE.search(der.lower())), len(der), bool(data)))
        log("SELFCHECK attempt=%d %s" % (attempt + 1, json.dumps(res)))
        if all(r[1] for r in res):
            ok = res
            break
        await asyncio.sleep(2)
    return bool(ok)


async def run(args):
    t_start = time.monotonic()
    units = build_units(args.plan, args.prefixes, args.groups)
    mine = [u for i, u in enumerate(units) if i % args.total == args.shard]
    n_ips = sum(u.num_addresses for u in mine)
    log(f"START shard={args.shard}/{args.total} plan={args.plan} units={len(units)}/{len(mine)} ips={n_ips} conc={args.conc} timeout={args.timeout} group={os.environ.get('GROUP_IDX','0')}/{args.groups}")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
    except Exception:
        pass

    sc = await selfcheck(ctx, min(args.conc, 8), max(4.0, min(args.timeout, 6.0)))
    log(f"START selfcheck={sc}")

    sem80 = asyncio.Semaphore(args.conc)
    sem443 = asyncio.Semaphore(args.conc)
    out = open(args.out, "a", buffering=1)
    blk_path = args.blocks_out or (args.out.replace(".jsonl", ".blocks.jsonl"))
    blkf = open(blk_path, "a", buffering=1)
    total_hits = 0
    total_ok80 = 0
    total_ok443 = 0
    total_ips = 0
    MAX_INFLIGHT = args.conc * 6

    for u in mine:
        block = str(u)
        b_ok80 = b_ok443 = b_hits = 0
        tb = time.monotonic()
        tasks = set()

        async def one(ip):
            nonlocal b_hits, b_ok80, b_ok443
            (d80, r80), (d443, r443) = await asyncio.gather(
                probe_port(ip, 80, sem80, args.timeout, ctx, args.read_timeout),
                probe_port(ip, 443, sem443, args.timeout, ctx, args.read_timeout),
            )
            if r80:
                b_ok80 += 1
                rec = classify(ip, 80, b"", r80)
                if rec:
                    b_hits += 1
                    out.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    log("HIT " + json.dumps({k: rec.get(k) for k in ("ip", "port", "kind", "status", "server", "location")}, ensure_ascii=False))
            if r443 or d443:
                b_ok443 += 1
                rec = classify(ip, 443, d443, r443)
                if rec:
                    b_hits += 1
                    out.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    log("HIT " + json.dumps({k: rec.get(k) for k in ("ip", "port", "kind", "status", "server", "location")}, ensure_ascii=False))

        for ipobj in u:
            ip = str(ipobj)
            t = asyncio.create_task(one(ip))
            tasks.add(t)
            t.add_done_callback(tasks.discard)
            if len(tasks) >= MAX_INFLIGHT:
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        dur = round(time.monotonic() - tb, 1)
        total_hits += b_hits
        total_ok80 += b_ok80
        total_ok443 += b_ok443
        total_ips += u.num_addresses
        blkf.write(json.dumps({"block": block, "ips": u.num_addresses, "ok80": b_ok80, "ok443": b_ok443,
                               "hits": b_hits, "dur": dur}, ensure_ascii=False) + "\n")
        el = time.monotonic() - t_start
        log(f"BLK shard={args.shard} {block} ok80={b_ok80} ok443={b_ok443} hits={b_hits} dur={dur}s cum_ip={total_ips}/{n_ips} rate={total_ips/el:.1f}/s")
    el = time.monotonic() - t_start
    log(f"DONE shard={args.shard} ip={total_ips} rate={total_ips/el:.1f}/s ok80={total_ok80} ok443={total_ok443} hits={total_hits} elapsed={el:.0f}s")
    out.close()
    blkf.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", default="cal")
    ap.add_argument("--prefixes", default="prefixes.txt")
    ap.add_argument("--groups", type=int, default=1)
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--total", type=int, default=1)
    ap.add_argument("--conc", type=int, default=200)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--read-timeout", type=float, default=2.0)
    ap.add_argument("--out", default="hits.jsonl")
    ap.add_argument("--blocks-out", default="")
    args = ap.parse_args()
    asyncio.run(run(args))


if __name__ == "__main__":
    main()

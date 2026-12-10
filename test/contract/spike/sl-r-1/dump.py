import re, sys, zlib
bt = open(sys.argv[1],'rb').read(); lt = open(sys.argv[2],'rb').read()
print(f"bt.pdf {len(bt)} bytes; lt.pdf {len(lt)} bytes; bt is byte-prefix of lt: {lt[:len(bt)]==bt}")
tail = lt[len(bt):]
print(f"appended update: {len(tail)} bytes\n")
# the original has how many revisions / startxref
print("startxref in bt:", re.findall(rb'startxref\s+(\d+)', bt)[-1].decode(), "| in lt:", re.findall(rb'startxref\s+(\d+)', lt)[-1].decode())
print("xref form of appended update:", "xref stream (/Type /XRef)" if b'/Type/XRef' in tail or b'/Type /XRef' in tail else ("classic xref table" if b'\nxref' in tail or tail.lstrip().startswith(b'xref') else "?"))
print("object streams (/ObjStm) in appended update:", b'/ObjStm' in tail)
print("trailer in appended update:", re.findall(rb'trailer\s*<<.*?>>', tail, re.S)[:1])
print()
def show(b, n=400):
    s = b.decode('latin1')
    s = re.sub(r'[^\x20-\x7e\n]', '.', s)
    return s if len(s)<=n else s[:n]+f'...[{len(s)-n} more]'
for m in re.finditer(rb'(\d+) (\d+) obj\s*(.*?)endobj', tail, re.S):
    num, gen, body = m.group(1).decode(), m.group(2).decode(), m.group(3)
    if b'stream' in body:
        head, _, rest = body.partition(b'stream')
        data = rest.strip(b'\r\n')
        data = data[:data.rfind(b'endstream')] if b'endstream' in data else data
        info = f"stream {len(data)} bytes"
        if b'FlateDecode' in head:
            try: info += f", inflated {len(zlib.decompress(data))} bytes"
            except Exception as e: info += " (inflate failed)"
        print(f"obj {num} {gen}: {show(head).strip()} <{info}>")
    else:
        print(f"obj {num} {gen}: {show(body).strip()}")

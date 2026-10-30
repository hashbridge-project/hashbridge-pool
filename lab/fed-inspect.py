"""Decode coinbases from `bitcoin-cli getblock <hash> 2` JSON objects on stdin and
check the ones P2Poolv2 built against TDR 01 (sections 2 and 4). Lab notes only:
amounts are display floats. Called by lab/fed-inspect.sh."""
import json
import sys

POOL_TAGS = ("P2Poolv2", "HashBridge-")


def blocks(text):
    dec, i = json.JSONDecoder(), 0
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return
        b, i = dec.raw_decode(text, i)
        yield b


def ascii_of(h):
    return "".join(chr(c) if 32 <= c < 127 else "." for c in bytes.fromhex(h))


def main():
    totals = {}
    for b in blocks(sys.stdin.read()):
        cb = b["tx"][0]
        tags = ascii_of(cb["vin"][0]["coinbase"])
        who = "p2pool" if any(t in tags for t in POOL_TAGS) else ("hub" if "/hashbridge/" in tags else "other")
        outs = cb["vout"]
        print("height %d %s txs=%d version=%d locktime=%d scriptSig=%r"
              % (b["height"], who, len(b["tx"]), cb["version"], cb["locktime"], tags))
        payees = []
        for o in outs:
            spk = o["scriptPubKey"]
            if spk["type"] == "nulldata":
                data = spk["hex"]
                if data.startswith("6a24aa21a9ed"):
                    kind = "witness-commitment"
                elif data[4:12] == "48425231":
                    kind = "HBR1"
                else:
                    kind = "op_return"
                short = data[:76] + ("..." if len(data) > 76 else "")
                print("    %14.8f  %-19s %s (%d bytes)" % (o["value"], kind, short, len(data) // 2))
            else:
                addr = spk.get("address", spk["type"])
                payees.append(addr)
                print("    %14.8f  %s" % (o["value"], addr))
        if who != "p2pool":
            continue
        last = outs[-1]["scriptPubKey"]
        prev = outs[-2]["scriptPubKey"] if len(outs) > 1 else {"type": "", "hex": ""}
        checks = [
            ("commitment is the last output: OP_RETURN PUSH32, value 0",
             last["hex"].startswith("6a20") and len(last["hex"]) == 68 and outs[-1]["value"] == 0),
            ("padding OP_RETURN just before it",
             prev["type"] == "nulldata" and not prev["hex"].startswith("6a24aa21a9ed")),
            ("coinbase version 2", cb["version"] == 2),
            ("locktime = height - 1", cb["locktime"] == b["height"] - 1),
            ("sequence 0xfffffffe", cb["vin"][0]["sequence"] == 0xFFFFFFFE),
            ("payees in address-string order", payees == sorted(payees)),
        ]
        for name, ok in checks:
            totals.setdefault(name, [0, 0])[0 if ok else 1] += 1
            print("    %s %s" % ("ok  " if ok else "FAIL", name))
    if totals:
        print("\nsummary over P2Poolv2 coinbases:")
        for name, (ok, bad) in totals.items():
            print("  %-58s ok %d  fail %d" % (name, ok, bad))


main()

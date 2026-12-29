"""Exercise a Win32 build with generated mail in disposable, isolated directories."""
import io
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

CHRS = b"\x01CHRS: CP1252 2"
LONG = b"  Synthetic visible text that must not be dropped or changed"
SHORT = b"  Hello there!"
WARN = "recovered joined visible text after CHRS: CP1252 2"
BAD = b"\x01CHRS: " + b"X" * 32
FIRST = b"1:100/1 00000001"
SECOND = b"1:100/1 00000002"


def conference(area):
    rec = bytearray(128)
    rec[3:8] = b"\x04Test"
    rec[110] = 1
    rec[112] = len(area)
    rec[113:113 + len(area)] = area
    return rec


def message(body, msgid=None, area=b"TEST", reply=None):
    data = struct.pack("<7H", 2, 1, 10, 100, 100, 0, 0)
    data += b"29 Dec 26  01:02:03\0Reader\0Tester\0Synthetic\0"
    data += b"AREA:" + area + b"\r"
    if msgid:
        data += b"\x01MSGID: " + msgid + b"\r"
    if reply:
        data += b"\x01REPLY: " + reply + b"\r"
    return data + body + b"\r\0"


def packet(*messages, dest=10):
    hdr = bytearray(58)
    struct.pack_into("<12H", hdr, 0, 1, dest, 2026, 11, 29, 1, 2, 3, 0, 2, 100, 100)
    struct.pack_into("<4H", hdr, 34, 1, 1, 0, 256)
    struct.pack_into("<3H", hdr, 44, 1, 1, 1)
    return bytes(hdr) + b"".join(messages) + b"\0\0"


def bundle(*packets, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for i, pkt in enumerate(packets):
            z.writestr("%08x.PKT" % (i + 1), pkt)
    return buf.getvalue()


class Lab:
    def __init__(self, root, exe):
        self.root = root
        self.exe = root / "SFTOSS32.EXE"
        shutil.copyfile(exe, self.exe)
        self.inbox = root / "in"
        self.msg = root / "msg"
        self.done = root / "done"
        self.cfg = root / "SFTOSS32.CFG"
        for path in (self.inbox, self.msg, root / "work", root / "out", root / "other"):
            path.mkdir()
        (root / "work/SFWHOSON.DAT").write_bytes(b"\xff\xff\0\0\0\0" * 256)
        (root / "SFMCONF.DAT").write_bytes(conference(b"TEST") + conference(b"OTHER"))
        self.cfg.write_text(
            "INBOUND in\nCONFDIR .\nWORKDIR work\nMSGDIR msg\nSYSTEM Test Board\n"
            "KEEPPROCESSED yes\nPROCESSEDDIR done\n"
            "[LINK FIRST]\nADDRESS 1:100/10\nHUB 1:100/1\nOUTDIR out\n"
            "NETMAILZONE 1\nAREA TEST\n"
            "[LINK SECOND]\nADDRESS 2:200/10\nHUB 2:200/1\nOUTDIR other\n"
            "NETMAILZONE 2\nAREA OTHER\n", encoding="ascii")

    def run(self, mode="-toss", code=0):
        p = subprocess.run([str(self.exe), mode], cwd=self.root, timeout=20,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output = p.stdout.decode("ascii", "replace")
        assert p.returncode == code, (p.returncode, output)
        return output

    def snapshot(self):
        return {f.name: f.read_bytes() for f in self.msg.iterdir()}

    def bodies(self, count):
        files = self.snapshot()
        ptr = files["SFMSG01.PTR"]
        dat = files["SFMSG01.DAT"]
        assert len(ptr) == 256 * count
        assert len(files["SFMSG01.IDX"]) == 16 * count
        assert len(dat) % 128 == 0
        result = []
        for i in range(count):
            start, size = struct.unpack_from("<HH", ptr, i * 256 + 160)
            assert (start + size) * 128 <= len(dat)
            result.append(b"".join(dat[k+1:k+1+dat[k]] for k in
                                   range(start * 128, (start + size) * 128, 128)))
        return result


def scenario(separated=False):
    join = b"\r" if separated else b""
    return bundle(packet(message(CHRS + join + LONG + b"\rNext line.", FIRST),
                         message(CHRS + join + SHORT, SECOND, reply=FIRST)))


def new():
    return tempfile.TemporaryDirectory(prefix="SFToss32 test ")


def compare_beta1(exe, old):
    """Generated traffic only. No field messages or packet passwords."""
    def batch(start, stop, joined):
        messages = []
        for i in range(start, stop):
            body = CHRS + b"\rPlain message %d" % i
            if i in (15, 19, 61):
                body = CHRS + (b"" if joined else b"\r") + LONG
            messages.append(message(body, b"1:100/1 %08x" % i))
        return bundle(packet(*messages))

    def feed(lab, joined, fail=False):
        for n, (start, stop) in enumerate(((1, 61), (61, 62))):
            path = lab.inbox / ("%08x.ZIP" % n)
            path.write_bytes(batch(start, stop, joined))
            log = lab.run(code=int(fail))
            if fail:
                assert path.exists() and "too long (68 bytes" in log
            else:
                assert not path.exists()
                assert log.count(WARN) == ((2, 1)[n] if joined else 0)

    with new() as name:
        lab = Lab(Path(name), old)
        assert "v1.07 Beta 1" in lab.run("-check")
        feed(lab, False)
        normal = lab.snapshot()
        assert len(lab.bodies(61)) == 61
    with new() as name:
        lab = Lab(Path(name), exe)
        feed(lab, True)
        assert lab.snapshot() == normal
    with new() as name:
        lab = Lab(Path(name), old)
        feed(lab, True, fail=True)
        lab.bodies(58)
        shutil.copyfile(exe, lab.exe)
        log = lab.run()
        assert log.count("duplicate (MSGID") == 58 and log.count("imported msg") == 3
        assert not list(lab.inbox.iterdir())
        assert lab.bodies(61).count(LONG + b"\x01") == 3
        assert len({s.split(b"\t")[0] for s in lab.snapshot()["SFMSG01.SIG"].splitlines()}) == 61
        lab.run("-check")
    with new() as name:
        lab = Lab(Path(name), old)
        (lab.inbox / "00000001.PKT").write_bytes(packet(message(CHRS + SHORT, FIRST)))
        lab.run()
        assert lab.bodies(1) == [b""]
    print("PASS: synthetic Beta 1 loss and 58+3 upgrade retry, clean 61-message comparison")


def exercise(exe):
    with new() as name:
        lab = Lab(Path(name), exe)
        assert "v1.07 Beta 2" in lab.run("-check")
        path = lab.inbox / "00000010.MO0"
        data = scenario()
        path.write_bytes(data)
        log = lab.run()
        assert log.count(WARN) == 2 and LONG.decode() not in log and SHORT.decode() not in log
        assert not path.exists() and (lab.done / path.name).read_bytes() == data
        assert lab.bodies(2) == [LONG + b"\x01Next line.\x01", SHORT + b"\x01"]
        reference = lab.snapshot()
        assert reference["SFMSG01.SIG"].splitlines() == [FIRST + b"\t1", SECOND + b"\t2"]
        assert struct.unpack_from("<ii", reference["SFMSG01.PTR"], 256 + 166) == (2, 1)
        path.write_bytes(data)
        assert lab.run().count("duplicate (MSGID") == 2
        assert lab.snapshot() == reference
        assert "Nothing to export" in lab.run("-scan")
        assert not list((lab.root / "out").iterdir()) and not list((lab.root / "other").iterdir())
        lab.run("-check")
        print("PASS: joined short/68-byte lines, threading, duplicate replay and empty scan")

    with new() as name:
        lab = Lab(Path(name), exe)
        (lab.inbox / "00000011.ZIP").write_bytes(scenario(separated=True))
        assert WARN not in lab.run()
        assert lab.snapshot() == reference
        print("PASS: DAT, PTR, IDX and SIG exactly match correctly separated input")

    early = message(CHRS + SHORT)
    late = message(BAD, FIRST)
    fixed = message(CHRS + LONG, FIRST)
    for suffix, bad, good in [
        ("PKT", packet(early, late), packet(early, fixed)),
        ("ZIP", bundle(packet(early), packet(late), method=zipfile.ZIP_STORED),
         bundle(packet(early), packet(fixed), method=zipfile.ZIP_STORED)),
    ]:
        with new() as name:
            lab = Lab(Path(name), exe)
            path = lab.inbox / ("00000012." + suffix)
            path.write_bytes(bad)
            for _ in range(2):
                log = lab.run(code=1)
                assert "failed body preflight" in log and WARN not in log
                assert lab.snapshot() == {} and path.read_bytes() == bad
                assert not list((lab.root / "UNKNOWN").iterdir())
            path.write_bytes(good)
            lab.run()
            assert not path.exists() and (lab.done / path.name).read_bytes() == good
            assert lab.bodies(2) == [SHORT + b"\x01", LONG + b"\x01"]
            assert lab.run().count("imported msg") == 0 and len(lab.bodies(2)) == 2
            print("PASS: %s two rejected retries, no early no-ID writes, corrected import once" % suffix)

    with new() as name:
        lab = Lab(Path(name), exe)
        # Force an archive failure AFTER both messages and signatures are committed.
        lab.done.write_bytes(b"synthetic obstacle")
        path = lab.inbox / "00000013.ZIP"
        path.write_bytes(scenario())
        assert "could not move" in lab.run(code=1)
        assert path.is_file() and lab.snapshot() == reference
        lab.done.unlink()
        assert lab.run().count("duplicate (MSGID") == 2
        assert not path.exists() and lab.snapshot() == reference
        print("PASS: real post-append archive failure and MSGID-protected retry")

    with new() as name:
        lab = Lab(Path(name), exe)
        path = lab.inbox / "00000014.PKT"
        path.write_bytes(packet(early, early))
        lab.run()
        assert lab.bodies(2) == [SHORT + b"\x01"] * 2
        assert "SFMSG01.SIG" not in lab.snapshot()
        # A deliberately reintroduced no-ID message has no persistent identity.
        path.write_bytes(packet(early))
        lab.run()
        assert lab.bodies(3) == [SHORT + b"\x01"] * 3
        print("LIMIT CONFIRMED: independent or replayed no-ID mail cannot be deduplicated")

    with new() as name:
        lab = Lab(Path(name), exe)
        path = lab.inbox / "00000015.PKT"
        path.write_bytes(packet(message(CHRS + SHORT, FIRST, area=b"LATER")))
        lab.run()
        saved = list((lab.root / "UNKNOWN").glob("*.MSG"))
        assert len(saved) == 1 and set(lab.snapshot()) == {"BADAREAS.LST"}
        assert CHRS + SHORT in saved[0].read_bytes()
        conf = lab.root / "SFMCONF.DAT"
        conf.write_bytes(conf.read_bytes() + conference(b"LATER"))
        lab.cfg.write_text(lab.cfg.read_text().replace("AREA TEST", "AREA TEST\nAREA LATER"))
        lab.run("-check")
        lab.run()
        assert not saved[0].exists()
        assert lab.snapshot()["SFMSG03.DAT"][1:len(SHORT)+2] == SHORT + b"\x01"
        lab.run("-check")
        print("PASS: UNKNOWN preserves original and reprocesses joined text after mapping")

    with new() as name:
        lab = Lab(Path(name), exe)
        path = lab.inbox / "00000016.PKT"
        path.write_bytes(packet(early, dest=99))
        lab.run()
        assert path.exists() and lab.snapshot() == {}
        path.write_bytes(packet(message(CHRS + SHORT, FIRST, area=b"OTHER")))
        assert "different link" in lab.run(code=1) and lab.snapshot() == {}
        path.write_bytes(packet(early))
        lock = lab.msg / "SFTOSS.BSY"
        lock.write_bytes(b"test owner")
        lab.run(code=1)
        assert lab.snapshot() == {"SFTOSS.BSY": b"test owner"} and path.exists()
        lock.unlink()
        lab.cfg.write_text(lab.cfg.read_text().replace("AREA TEST", "PKTPW TESTONLY\nAREA TEST"))
        assert "packet password" in lab.run(code=1) and path.exists() and lab.snapshot() == {}
        print("PASS: foreign destination, wrong link, lock and password guards")

    with new() as name:
        lab = Lab(Path(name), exe)
        lab.cfg.write_text(lab.cfg.read_text().split("[LINK")[0] +
                           "ADDRESS 1:100/10\nHUB 1:100/1\nOUTDIR out\n")
        lab.run("-check")
        path = lab.inbox / "00000017.PKT"
        path.write_bytes(packet(early))
        lab.run()
        assert lab.bodies(1) == [SHORT + b"\x01"]
        # Make the disposable record a local unsent post (MsgSent, Received).
        ptr = lab.msg / "SFMSG01.PTR"
        record = bytearray(ptr.read_bytes())
        record[153] = record[159] = 0
        ptr.write_bytes(record)
        assert "committed 1 exported" in lab.run("-scan")
        outbound, = (lab.root / "out").iterdir()
        with zipfile.ZipFile(outbound) as archive:
            member, = archive.namelist()
            pkt = archive.read(member)
        snapshot = lab.snapshot()
        sent_id = snapshot["SFMSG01.SIG"].split(b"\t")[0]
        assert b"\x01MSGID: " + sent_id + b"\r" in pkt and SHORT in pkt
        assert b"AREA:TEST\r" in pkt and b"SEEN-BY: 100/10 1\r" in pkt
        assert "Nothing to export" in lab.run("-scan")
        path.write_bytes(packet(message(CHRS + SHORT, sent_id)))
        assert "duplicate (MSGID" in lab.run()
        assert lab.snapshot() == snapshot
        lab.run("-check")
        print("PASS: legacy CFG, outbound ZIP, second scan and returned local MSGID")


if __name__ == "__main__":
    if os.name != "nt" or not __debug__:
        raise SystemExit("Use Windows Python without -O.")
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "SFTOSS32.EXE").resolve(strict=True)
    exercise(binary)
    if len(sys.argv) == 3:
        compare_beta1(binary, Path(sys.argv[2]).resolve(strict=True))

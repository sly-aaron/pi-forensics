"""Fast NTFS MFT / ADS lookup helper for pi-forensics workers.

Usage:
  python -I tools/mft_query.py --image <e01> --path "\\Users\\...\\file.ext"
  python -I tools/mft_query.py --image <e01> --path "\\Users\\...\\file.zip" --ads Zone.Identifier
  python -I tools/mft_query.py --image <e01> --path "\\Users\\...\\image.jpg" --magic

It opens the image read-only via dissect, resolves the path through the NTFS
MFT index, and prints JSON. It does not scan the whole MFT.
"""

import argparse
import json
import sys

from dissect.target import Target
from dissect.ntfs.mft import ATTRIBUTE_TYPE_CODE

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def iso(dt):
    return dt.isoformat() if dt is not None else None


def get_record(mft, path):
    candidates = [path]
    if path.startswith("\\"):
        candidates.append(path.replace("\\", "/"))
    if not path.startswith("\\"):
        candidates.append("\\" + path)
    last = None
    for candidate in candidates:
        try:
            return mft.get(candidate)
        except Exception as exc:
            last = exc
    raise last


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--path", required=True)
    parser.add_argument("--ads", default=None, help="alternate data stream name, e.g. Zone.Identifier")
    parser.add_argument("--magic", action="store_true", help="include first 32 bytes")
    args = parser.parse_args()

    target = Target.open(args.image)
    fs = target.fs.mounts["c:"]
    rec = get_record(fs.ntfs.mft, args.path)

    result = {
        "path": args.path,
        "full_path": rec.full_path(),
        "record": str(rec),
        "filenames": rec.filenames(),
        "si": None,
        "fn": [],
        "ads": {},
    }

    for attr in rec.attributes[ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION]:
        result["si"] = {
            "creation_time": iso(attr.creation_time),
            "last_modification_time": iso(attr.last_modification_time),
            "last_change_time": iso(attr.last_change_time),
            "last_access_time": iso(attr.last_access_time),
        }

    for attr in rec.attributes[ATTRIBUTE_TYPE_CODE.FILE_NAME]:
        result["fn"].append({
            "file_name": attr.file_name,
            "flags": attr.flags,
            "creation_time": iso(attr.creation_time),
            "last_modification_time": iso(attr.last_modification_time),
            "last_change_time": iso(attr.last_change_time),
            "last_access_time": iso(attr.last_access_time),
            "file_size": attr.file_size,
        })

    for attr in rec.attributes[ATTRIBUTE_TYPE_CODE.DATA]:
        name = attr.name or ""
        if args.ads is not None and name != args.ads:
            continue
        try:
            data = attr.data()
        except Exception as exc:
            result["ads"][name] = {"error": f"{type(exc).__name__}: {exc}"}
            continue
        item = {"size": len(data), "hex": data[:64].hex()}
        if name and len(data) <= 8192:
            item["text"] = data.decode("utf-8", "replace")
        result["ads"][name] = item

    if args.magic:
        try:
            with fs.open(args.path) as fh:
                result["magic_hex"] = fh.read(32).hex()
        except Exception as exc:
            result["magic_error"] = f"{type(exc).__name__}: {exc}"

    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

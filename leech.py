#!/usr/bin/env python3
# leech - rips every scrap of metadata out of an image: EXIF, GPS, IPTC, XMP,
# PNG text chunks, embedded thumbnails, hidden trailing data, the works.
#
# pure python 3 standard library. no pip install, runs anywhere python3 does.

import argparse
import binascii
import hashlib
import json
import os
import struct
import sys
import urllib.parse
import urllib.request
import zlib

# ---------------------------------------------------------------------------
# TIFF/EXIF tag tables (not exhaustive, anything unknown still gets printed
# by its hex tag id so nothing is silently dropped)

IFD_TAGS = {
    0x0100: "ImageWidth", 0x0101: "ImageHeight", 0x0102: "BitsPerSample",
    0x0103: "Compression", 0x0106: "PhotometricInterpretation",
    0x010E: "ImageDescription", 0x010F: "Make", 0x0110: "Model",
    0x0111: "StripOffsets", 0x0112: "Orientation", 0x0115: "SamplesPerPixel",
    0x0116: "RowsPerStrip", 0x0117: "StripByteCounts", 0x011A: "XResolution",
    0x011B: "YResolution", 0x0128: "ResolutionUnit", 0x0131: "Software",
    0x0132: "DateTime", 0x013B: "Artist", 0x013E: "WhitePoint",
    0x013F: "PrimaryChromaticities", 0x0211: "YCbCrCoefficients",
    0x0213: "YCbCrPositioning", 0x0214: "ReferenceBlackWhite",
    0x8298: "Copyright", 0x8769: "ExifIFDPointer", 0x8825: "GPSInfoIFDPointer",
    0x0201: "JPEGInterchangeFormat", 0x0202: "JPEGInterchangeFormatLength",
}

EXIF_TAGS = {
    0x829A: "ExposureTime", 0x829D: "FNumber", 0x8822: "ExposureProgram",
    0x8824: "SpectralSensitivity", 0x8827: "ISOSpeedRatings",
    0x8830: "SensitivityType", 0x9000: "ExifVersion", 0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized", 0x9101: "ComponentsConfiguration",
    0x9102: "CompressedBitsPerPixel", 0x9201: "ShutterSpeedValue",
    0x9202: "ApertureValue", 0x9203: "BrightnessValue",
    0x9204: "ExposureBiasValue", 0x9205: "MaxApertureValue",
    0x9206: "SubjectDistance", 0x9207: "MeteringMode", 0x9208: "LightSource",
    0x9209: "Flash", 0x920A: "FocalLength", 0x9214: "SubjectArea",
    0x927C: "MakerNote", 0x9286: "UserComment", 0x9290: "SubSecTime",
    0x9291: "SubSecTimeOriginal", 0x9292: "SubSecTimeDigitized",
    0xA000: "FlashpixVersion", 0xA001: "ColorSpace", 0xA002: "PixelXDimension",
    0xA003: "PixelYDimension", 0xA004: "RelatedSoundFile",
    0xA005: "InteropIFDPointer", 0xA20E: "FocalPlaneXResolution",
    0xA20F: "FocalPlaneYResolution", 0xA210: "FocalPlaneResolutionUnit",
    0xA215: "ExposureIndex", 0xA217: "SensingMethod", 0xA300: "FileSource",
    0xA301: "SceneType", 0xA401: "CustomRendered", 0xA402: "ExposureMode",
    0xA403: "WhiteBalance", 0xA404: "DigitalZoomRatio", 0xA405: "FocalLengthIn35mmFilm",
    0xA406: "SceneCaptureType", 0xA407: "GainControl", 0xA408: "Contrast",
    0xA409: "Saturation", 0xA40A: "Sharpness", 0xA420: "ImageUniqueID",
    0xA430: "CameraOwnerName", 0xA431: "BodySerialNumber",
    0xA432: "LensSpecification", 0xA433: "LensMake", 0xA434: "LensModel",
    0xA435: "LensSerialNumber",
}

GPS_TAGS = {
    0x00: "GPSVersionID", 0x01: "GPSLatitudeRef", 0x02: "GPSLatitude",
    0x03: "GPSLongitudeRef", 0x04: "GPSLongitude", 0x05: "GPSAltitudeRef",
    0x06: "GPSAltitude", 0x07: "GPSTimeStamp", 0x08: "GPSSatellites",
    0x09: "GPSStatus", 0x0A: "GPSMeasureMode", 0x0B: "GPSDOP",
    0x0C: "GPSSpeedRef", 0x0D: "GPSSpeed", 0x0E: "GPSTrackRef",
    0x0F: "GPSTrack", 0x10: "GPSImgDirectionRef", 0x11: "GPSImgDirection",
    0x12: "GPSMapDatum", 0x13: "GPSDestLatitudeRef", 0x14: "GPSDestLatitude",
    0x15: "GPSDestLongitudeRef", 0x16: "GPSDestLongitude", 0x1B: "GPSProcessingMethod",
    0x1D: "GPSDateStamp",
}

IPTC_DATASETS = {
    5: "ObjectName", 25: "Keywords", 40: "SpecialInstructions",
    55: "DateCreated", 80: "By-line", 85: "By-lineTitle", 90: "City",
    92: "Sublocation", 95: "ProvinceState", 101: "Country",
    103: "OriginalTransmissionReference", 105: "Headline", 110: "Credit",
    115: "Source", 116: "CopyrightNotice", 118: "Contact",
    120: "Caption-Abstract", 122: "Writer-Editor",
}

TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}


# ---------------------------------------------------------------------------
# TIFF/EXIF parsing (shared by JPEG's APP1 Exif segment and PNG's eXIf chunk)

def decode_value(raw, typ, count, endian):
    if typ == 2:  # ASCII
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    if typ in (5, 10):  # RATIONAL / SRATIONAL
        step = 8
        vals = []
        for i in range(count):
            num, den = struct.unpack_from(endian + ("II" if typ == 5 else "ii"), raw, i * step)
            vals.append(num / den if den else 0)
        return vals[0] if count == 1 else tuple(vals)
    if typ in (3, 8):  # SHORT / SSHORT
        fmt = "H" if typ == 3 else "h"
        vals = struct.unpack_from(endian + fmt * count, raw, 0)
        return vals[0] if count == 1 else vals
    if typ in (4, 9):  # LONG / SLONG
        fmt = "I" if typ == 4 else "i"
        vals = struct.unpack_from(endian + fmt * count, raw, 0)
        return vals[0] if count == 1 else vals
    if typ == 11:  # FLOAT
        vals = struct.unpack_from(endian + "f" * count, raw, 0)
        return vals[0] if count == 1 else vals
    if typ == 12:  # DOUBLE
        vals = struct.unpack_from(endian + "d" * count, raw, 0)
        return vals[0] if count == 1 else vals
    # BYTE / SBYTE / UNDEFINED: just hand back raw bytes, capped so a huge
    # blob (looking at you, MakerNote) doesn't wreck the output
    return raw[:64]


def read_ifd(data, offset, endian):
    if offset + 2 > len(data):
        return {}, 0
    (count,) = struct.unpack_from(endian + "H", data, offset)
    entries = {}
    for i in range(count):
        entry_off = offset + 2 + i * 12
        if entry_off + 12 > len(data):
            break
        tag, typ, cnt = struct.unpack_from(endian + "HHI", data, entry_off)
        size = TYPE_SIZES.get(typ, 1) * cnt
        if size <= 4:
            raw = data[entry_off + 8: entry_off + 8 + size]
        else:
            (val_off,) = struct.unpack_from(endian + "I", data, entry_off + 8)
            raw = data[val_off: val_off + size]
        if typ not in TYPE_SIZES or len(raw) < min(size, TYPE_SIZES.get(typ, 1)):
            continue
        entries[tag] = decode_value(raw, typ, cnt, endian)

    next_off = 0
    next_field = offset + 2 + count * 12
    if next_field + 4 <= len(data):
        (next_off,) = struct.unpack_from(endian + "I", data, next_field)
    return entries, next_off


def parse_tiff(data):
    """data starts at the TIFF header ('II*\\0' or 'MM\\0*')."""
    if len(data) < 8:
        return {}

    byte_order = data[0:2]
    if byte_order == b"II":
        endian = "<"
    elif byte_order == b"MM":
        endian = ">"
    else:
        return {}

    (ifd0_offset,) = struct.unpack_from(endian + "I", data, 4)
    ifd0, ifd1_offset = read_ifd(data, ifd0_offset, endian)

    result = {"IFD0": tag_names(ifd0, IFD_TAGS)}

    if 0x8769 in ifd0:
        exif_ifd, _ = read_ifd(data, ifd0[0x8769], endian)
        result["ExifIFD"] = tag_names(exif_ifd, EXIF_TAGS)

    if 0x8825 in ifd0:
        gps_ifd, _ = read_ifd(data, ifd0[0x8825], endian)
        result["GPS"] = tag_names(gps_ifd, GPS_TAGS)

    if ifd1_offset:
        ifd1, _ = read_ifd(data, ifd1_offset, endian)
        thumb_off = ifd1.get(0x0201)
        thumb_len = ifd1.get(0x0202)
        if thumb_off and thumb_len:
            result["_thumbnail"] = data[thumb_off: thumb_off + thumb_len]

    return result


def tag_names(entries, table):
    out = {}
    for tag, value in entries.items():
        name = table.get(tag, f"0x{tag:04X}")
        if isinstance(value, bytes):
            value = "0x" + value.hex()
        out[name] = value
    return out


def gps_to_decimal(gps):
    lat = gps.get("GPSLatitude")
    lat_ref = gps.get("GPSLatitudeRef")
    lon = gps.get("GPSLongitude")
    lon_ref = gps.get("GPSLongitudeRef")
    if not (lat and lon and lat_ref and lon_ref):
        return None

    def to_deg(dms):
        d, m, s = dms
        return d + m / 60 + s / 3600

    lat_dec = to_deg(lat)
    lon_dec = to_deg(lon)
    if lat_ref in ("S", b"S"):
        lat_dec = -lat_dec
    if lon_ref in ("W", b"W"):
        lon_dec = -lon_dec
    return lat_dec, lon_dec


# ---------------------------------------------------------------------------
# JPEG

def parse_jpeg(data):
    if data[0:2] != b"\xFF\xD8":
        return None

    result = {}
    pos = 2
    eoi_pos = None

    while pos + 1 < len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        marker = data[pos + 1]

        if marker == 0xD9:  # EOI
            eoi_pos = pos
            break
        if marker in (0x01,) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue

        if pos + 4 > len(data):
            break
        length = struct.unpack_from(">H", data, pos + 2)[0]
        seg = data[pos + 4: pos + 2 + length]

        if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            result["exif"] = parse_tiff(seg[6:])
        elif marker == 0xE1 and seg.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
            result["xmp"] = seg[len(b"http://ns.adobe.com/xap/1.0/\x00"):].decode("utf-8", errors="replace")
        elif marker == 0xED and seg.startswith(b"Photoshop 3.0\x00"):
            result["iptc"] = parse_iptc_8bim(seg[14:])
        elif marker == 0xFE:  # COM comment
            result.setdefault("comments", []).append(seg.decode("utf-8", errors="replace"))
        elif marker in (0xC0, 0xC1, 0xC2, 0xC3):  # SOF: dimensions
            precision = seg[0]
            height, width = struct.unpack_from(">HH", seg, 1)
            components = seg[5]
            result["frame"] = {
                "precision_bits": precision, "width": width,
                "height": height, "components": components,
            }

        pos += 2 + length

    if eoi_pos is not None:
        trailing = data[eoi_pos + 2:]
        if trailing:
            result["trailing_data"] = {
                "byte_count": len(trailing),
                "preview_hex": trailing[:32].hex(),
            }

    return result


def parse_iptc_8bim(data):
    records = {}
    pos = 0
    while pos + 4 <= len(data):
        if data[pos:pos + 4] != b"8BIM":
            pos += 1
            continue
        pos += 4
        if pos + 2 > len(data):
            break
        resource_id = struct.unpack_from(">H", data, pos)[0]
        pos += 2
        name_len = data[pos]
        pos += 1 + name_len
        if (1 + name_len) % 2 == 1:
            pos += 1  # pad to even
        if pos + 4 > len(data):
            break
        size = struct.unpack_from(">I", data, pos)[0]
        pos += 4
        block = data[pos: pos + size]
        pos += size + (size % 2)

        if resource_id == 0x0404:
            records.update(parse_iptc_block(block))

    return records


def parse_iptc_block(data):
    out = {}
    pos = 0
    while pos + 5 <= len(data):
        if data[pos] != 0x1C:
            pos += 1
            continue
        record, dataset, length = struct.unpack_from(">BBH", data, pos + 1)
        pos += 5
        value = data[pos: pos + length].decode("utf-8", errors="replace")
        pos += length
        name = IPTC_DATASETS.get(dataset, f"record{record}.tag{dataset}")
        if name in out:
            if isinstance(out[name], list):
                out[name].append(value)
            else:
                out[name] = [out[name], value]
        else:
            out[name] = value
    return out


# ---------------------------------------------------------------------------
# PNG

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def parse_png(data):
    if data[:8] != PNG_SIGNATURE:
        return None

    result = {"text": {}, "chunks": []}
    pos = 8
    iend_pos = None

    while pos + 8 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4: pos + 8].decode("ascii", errors="replace")
        chunk_data = data[pos + 8: pos + 8 + length]
        result["chunks"].append({"type": ctype, "size": length})

        if ctype == "IHDR" and length >= 13:
            width, height, bit_depth, color_type = struct.unpack_from(">IIBB", chunk_data, 0)
            result["ihdr"] = {"width": width, "height": height, "bit_depth": bit_depth, "color_type": color_type}
        elif ctype == "tEXt":
            if b"\x00" in chunk_data:
                key, _, val = chunk_data.partition(b"\x00")
                result["text"][key.decode("latin-1")] = val.decode("latin-1", errors="replace")
        elif ctype == "zTXt":
            if b"\x00" in chunk_data:
                key, _, rest = chunk_data.partition(b"\x00")
                try:
                    val = zlib.decompress(rest[1:]).decode("utf-8", errors="replace")
                except zlib.error:
                    val = "<failed to decompress>"
                result["text"][key.decode("latin-1")] = val
        elif ctype == "iTXt":
            parts = chunk_data.split(b"\x00", 4)
            if len(parts) == 5:
                key, compressed, _method, _lang, rest = parts
                if compressed == b"\x01":
                    try:
                        val = zlib.decompress(rest).decode("utf-8", errors="replace")
                    except zlib.error:
                        val = "<failed to decompress>"
                else:
                    val = rest.decode("utf-8", errors="replace")
                result["text"][key.decode("utf-8", errors="replace")] = val
        elif ctype == "eXIf":
            result["exif"] = parse_tiff(chunk_data)
        elif ctype == "pHYs" and length >= 9:
            ppu_x, ppu_y, unit = struct.unpack_from(">IIB", chunk_data, 0)
            result["physical_pixel_size"] = {"ppu_x": ppu_x, "ppu_y": ppu_y, "unit": "meter" if unit == 1 else "unknown"}
        elif ctype == "tIME" and length >= 7:
            year, month, day, hour, minute, second = struct.unpack_from(">HBBBBB", chunk_data, 0)
            result["last_modified"] = f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"
        pos += 8 + length + 4  # data + CRC

        if ctype == "IEND":
            iend_pos = pos
            break  # PNG spec: IEND is always the last chunk, don't try to parse past it

    if iend_pos is not None and iend_pos < len(data):
        trailing = data[iend_pos:]
        if trailing:
            result["trailing_data"] = {"byte_count": len(trailing), "preview_hex": trailing[:32].hex()}

    return result


# ---------------------------------------------------------------------------
# top level

def detect_format(data):
    if data[:2] == b"\xFF\xD8":
        return "jpeg"
    if data[:8] == PNG_SIGNATURE:
        return "png"
    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[4:12] == b"ftypheic" or data[4:12] == b"ftypmif1":
        return "heic"
    return "unknown"


def file_hashes(data):
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def reverse_geocode(lat, lon):
    url = "https://nominatim.openstreetmap.org/reverse?" + urllib.parse.urlencode({
        "lat": lat, "lon": lon, "format": "json",
    })
    req = urllib.request.Request(url, headers={"User-Agent": "leech-metadata-tool/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data.get("display_name")
    except Exception:
        return None


def analyze(path, geocode=True, save_thumb=None):
    with open(path, "rb") as f:
        data = f.read()

    fmt = detect_format(data)
    stat = os.stat(path)

    report = {
        "file": {
            "path": os.path.abspath(path),
            "size_bytes": len(data),
            "format": fmt,
            "modified": stat.st_mtime,
            **file_hashes(data),
        }
    }

    parsed = None
    if fmt == "jpeg":
        parsed = parse_jpeg(data)
    elif fmt == "png":
        parsed = parse_png(data)
    else:
        report["note"] = f"'{fmt}' isn't deeply parsed yet, only file-level info is available."

    if parsed:
        thumb = None
        exif = parsed.get("exif")
        if exif:
            thumb = exif.pop("_thumbnail", None)
        report.update(parsed)

        gps = exif.get("GPS") if exif else None
        if gps:
            coords = gps_to_decimal(gps)
            if coords:
                lat, lon = coords
                location = {
                    "latitude": lat, "longitude": lon,
                    "maps_url": f"https://www.google.com/maps?q={lat},{lon}",
                }
                if geocode:
                    address = reverse_geocode(lat, lon)
                    if address:
                        location["address"] = address
                report["location"] = location

        if thumb and save_thumb:
            with open(save_thumb, "wb") as f:
                f.write(thumb)
            report["thumbnail_extracted_to"] = save_thumb
        elif thumb:
            report["embedded_thumbnail"] = {"byte_count": len(thumb), "note": "pass --extract-thumbnail <path> to save it"}

    return report


def print_report(report):
    def walk(obj, indent=0):
        pad = "  " * indent
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, (dict, list)) and v:
                    print(f"{pad}{k}:")
                    walk(v, indent + 1)
                else:
                    print(f"{pad}{k}: {v}")
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    walk(item, indent)
                else:
                    print(f"{pad}- {item}")

    walk(report)


def main():
    parser = argparse.ArgumentParser(
        description="Rips every scrap of metadata out of an image: EXIF, GPS, IPTC, XMP, PNG text chunks, "
                    "embedded thumbnails, and hidden trailing data."
    )
    parser.add_argument("path", help="image file to inspect")
    parser.add_argument("--json", action="store_true", help="output as JSON instead of plain text")
    parser.add_argument("--no-geocode", action="store_true",
                        help="skip the reverse geocoding network call even if GPS data is found")
    parser.add_argument("--extract-thumbnail", metavar="PATH",
                        help="save the embedded EXIF thumbnail (if any) to this path")
    args = parser.parse_args()

    # windows consoles default to a legacy codepage that can't print a lot of
    # what shows up in metadata (curly quotes, emoji, foreign scripts). force
    # utf-8 out so this doesn't crash on a weird string.
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass

    if not os.path.isfile(args.path):
        sys.exit(f"Error: {args.path} is not a file")

    report = analyze(args.path, geocode=not args.no_geocode, save_thumb=args.extract_thumbnail)

    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print_report(report)


if __name__ == "__main__":
    main()

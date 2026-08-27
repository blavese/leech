# leech

Rips every scrap of metadata out of an image and tries to figure out where it was taken.

Pure Python 3 standard library. No pip install, no dependencies. Runs on Windows, macOS, Linux, anywhere python3 does.

## usage

```bash
python leech.py photo.jpg
```

```bash
python leech.py photo.jpg --json
python leech.py photo.jpg --no-geocode
python leech.py photo.jpg --extract-thumbnail thumb.jpg
```

## what it pulls out

- Full EXIF: camera make/model, lens, exposure, ISO, timestamps, software, artist, everything in IFD0/ExifIFD
- GPS coordinates, converted to decimal degrees, plus a Google Maps link
- Reverse geocoding (address lookup via OpenStreetMap) if GPS data is present, unless you pass `--no-geocode`
- IPTC (byline, caption, city, keywords, credit, copyright)
- XMP (raw embedded XML)
- PNG text chunks (tEXt, zTXt, iTXt), physical DPI, last-modified timestamp
- Embedded EXIF thumbnail, extractable to a file
- File hashes (MD5, SHA1, SHA256)
- Hidden trailing data appended after the image's real end marker, sometimes used to smuggle extra files

JPEG and PNG get the full treatment. TIFF, WebP, and HEIC are detected but not deeply parsed yet, you still get file-level info and hashes.

## why no dependencies

EXIF/TIFF, IPTC, and PNG chunk structures are all just documented binary formats. Parsing them by hand with `struct` keeps this at zero install steps: copy the file, run it, done. No wheel to fail to build on some odd platform.

## privacy note

Reverse geocoding sends the extracted coordinates to a public OpenStreetMap API over HTTPS. That's the only network call this makes, and only when GPS data exists and `--no-geocode` isn't set.

## license

MIT, see [LICENSE](LICENSE).

from hashlib import sha256
from pathlib import Path
import re
from stat import S_IMODE, S_ISDIR, S_ISREG
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "target/x86_64-unknown-linux-musl/release/parsa"
FILES = (
    "start.sh",
    ".env.example",
    "Procfile",
    "LICENSE",
    "THIRD_PARTY_NOTICES",
    "assets/dashboard.html",
    "assets/login.html",
    "assets/style.css",
    "assets/app.js",
    "assets/qr.js",
    "assets/logo.png",
)


REVIEWED = {
    "LICENSE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
    "THIRD_PARTY_NOTICES": "9638218a1a923a088cd6ed758198dbbc08e2c686fa2ee30cdc37bbbfb357c2b3",
    "Cargo.lock": "aafead625bcd8281072aadd4e183a06f976b9b8101a7230659c7bfb4f308fdb6",
    "assets/qr.js": "d8ce08e2791106683ec56b46a04d3634e7454980972abb77b1cc8c955bfcc7d4",
}


def digest(stream):
    result = sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        result.update(block)
    return result.digest()


BUILD_PATH = re.compile(
    rb"(?i)(?:[a-z]:[\\/]Users[\\/]|[a-z]:\\[^\x00\r\n]{1,140}\\(?:registry|src|target|git|toolchains)\\|/(?:home|Users|root|tmp)/)"
)


def build_path_match(data):
    route = b"/api/vless/users"
    return BUILD_PATH.search(data.replace(route, b"\0" * len(route)))


def has_build_path(data):
    return build_path_match(data) is not None


def check_path_detection():
    route = b"/api/vless/users"
    for prefix in (b"", route, route + b"/api/settings"):
        for path in (b"/home/runner/", b"/tmp/build/", b"/root/.cargo/", b"/Users/dev/",
                     b"/users/dev/", rb"C:\Users\dev", rb"D:\project\target\release"):
            match = build_path_match(prefix + path)
            if match is None or match.start() != len(prefix):
                raise ValueError("Build path missed after a route literal")
    if has_build_path(route + b"/api/connections") or has_build_path(route + b"/sub/"):
        raise ValueError("Application route mistaken for a build path")


def verify(archive, root, binary):
    for name, fingerprint in REVIEWED.items():
        path = root / name
        if path.is_symlink() or sha256(path.read_bytes()).hexdigest() != fingerprint:
            raise ValueError("License review inputs changed")
    if binary.is_symlink() or not binary.is_file():
        raise ValueError("Expected regular binary")
    match = build_path_match(binary.read_bytes())
    if match:
        category = match.group() if match.group().startswith(b"/") else b"Windows"
        offset = match.start()
        section = "standalone" if offset == 0 or match.string[offset - 1] == 0 else "embedded"
        raise ValueError(f"Absolute build path in executable at byte {offset} ({category!r}, {section})")
    files = {name: root / name for name in FILES}
    files["parsa"] = binary
    directories = {"assets/", "data/"}
    expected = set(files) | directories
    with ZipFile(archive) as package:
        entries = package.infolist()
        if package.comment or any(e.extra or e.comment for e in entries):
            raise ValueError("Unexpected archive metadata")
        if len(entries) != len(expected) or set(package.namelist()) != expected:
            raise ValueError("Unexpected, missing or duplicate archive entries")
        for entry in entries:
            name = entry.filename
            mode = entry.external_attr >> 16
            if name in directories:
                if not S_ISDIR(mode) or entry.file_size:
                    raise ValueError("Invalid directory entry")
                if S_IMODE(mode) != (0o700 if name == "data/" else 0o755):
                    raise ValueError("Unexpected directory permissions")
                continue
            source = files[name]
            if not S_ISREG(mode) or source.is_symlink() or not source.is_file():
                raise ValueError("Expected regular package files")
            required_mode = 0o755 if name in {"parsa", "start.sh"} else 0o644
            if S_IMODE(mode) != required_mode:
                raise ValueError("Invalid file permissions")
            if entry.file_size != source.stat().st_size:
                raise ValueError("Package file size mismatch")
            with source.open("rb") as original, package.open(entry) as actual:
                if digest(original) != digest(actual):
                    raise ValueError("Package content mismatch")


if __name__ == "__main__":
    check_path_detection()
    verify(ROOT / "Parsa-Linux-x86_64-musl.zip", ROOT, BINARY)

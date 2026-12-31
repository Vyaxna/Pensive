from hashlib import sha256
from io import BytesIO
from pathlib import Path
import os
import subprocess
import tarfile
import tempfile
from urllib.request import urlopen


VERSION = "0.22.3"
PACKAGE = f"cargo-deny-{VERSION}-x86_64-unknown-linux-musl"
URL = f"https://github.com/EmbarkStudios/cargo-deny/releases/download/{VERSION}/{PACKAGE}.tar.gz"
DIGEST = "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c"


def main() -> None:
    with urlopen(URL, timeout=60) as response:
        payload = response.read(8 * 1024 * 1024)
    if sha256(payload).hexdigest() != DIGEST:
        raise SystemExit("cargo-deny checksum mismatch")

    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        tool = Path(folder) / "cargo-deny"
        with tarfile.open(fileobj=BytesIO(payload), mode="r:gz") as archive:
            member = archive.getmember(f"{PACKAGE}/cargo-deny")
            if not member.isfile():
                raise SystemExit("Invalid cargo-deny archive member")
            with archive.extractfile(member) as source:
                tool.write_bytes(source.read())
        tool.chmod(0o700)
        subprocess.run([str(tool), "--locked", "--all-features", "check"], check=True)


if __name__ == "__main__":
    main()

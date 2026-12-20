import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_wheel_ships_server_license() -> None:
    out = Path(tempfile.mkdtemp(prefix="plecost-wheel-"))
    try:
        subprocess.run(
            ["uv", "build", "--wheel", "-o", str(out)], cwd=ROOT, check=True, capture_output=True
        )
        (wheel,) = out.glob("plecost-*.whl")
        with zipfile.ZipFile(wheel) as zf:
            names = zf.namelist()
            assert "plecost/server/LICENSE" in names
            meta = next(n for n in names if n.endswith("METADATA"))
            text = zf.read(meta).decode()
        assert "LicenseRef-Plecost-Server-1.0" in text
        assert "Provides-Extra: server" in text
    finally:
        shutil.rmtree(out, ignore_errors=True)


def test_script_and_extra_declared() -> None:
    text = (ROOT / "pyproject.toml").read_text()
    assert 'plecost-server = "plecost.server.cli:main"' in text
    assert 'server = ["fastapi>=0.120", "uvicorn>=0.37", "streaq>=8,<9"]' in text

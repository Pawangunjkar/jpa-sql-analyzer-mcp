"""
Capture real Hibernate 5 (Spring Boot 2.7.18) and Hibernate 6 (Spring Boot 3.4.1) logs
across all logging variants under tests/fixtures/real/.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import datetime
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS_DIR = ROOT / "tests" / "fixtures" / "apps"
REAL_DIR = ROOT / "tests" / "fixtures" / "real"

VARIANTS = [
    ("sql-binds", "sql-binds"),
    ("sql-formatted", "sql-formatted"),
    ("show-sql", "show-sql"),
    ("statistics", "statistics"),
    ("slow-query", "slow-query"),
    ("p6spy", "p6spy"),
    ("datasource-proxy", "datasource-proxy"),
    ("batch-fixed", "sql-binds,batch-fixed"),
    ("sql-p6spy", "sql-binds,p6spy"),
]


def _find_java_and_mvn() -> tuple[str, str]:
    jdk25 = Path(r"C:\Program Files\Java\jdk-25\bin\java.exe")
    java_exe = str(jdk25) if jdk25.exists() else (shutil.which("java") or "java")
    mvn_exe = shutil.which("mvn.cmd") or shutil.which("mvn") or "mvn"
    return java_exe, mvn_exe


def _build_app(app_dir: Path, mvn_exe: str, env: dict[str, str]) -> Path:
    print(f"Building {app_dir.name}...", flush=True)
    proc = subprocess.run(
        [mvn_exe, "-B", "-q", "package", "-DskipTests"],
        cwd=str(app_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Maven build failed for {app_dir.name}:\n{proc.stdout}\n{proc.stderr}")
    jars = list((app_dir / "target").glob("*.jar"))
    jars = [j for j in jars if not j.name.endswith(".original")]
    if not jars:
        raise FileNotFoundError(f"No built jar found in {app_dir / 'target'}")
    return jars[0]


def _run_variant(
    app_name: str,
    jar_path: Path,
    variant_name: str,
    profiles: str,
    java_exe: str,
    extra_jvm_args: list[str],
    out_dir: Path,
    env: dict[str, str],
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{variant_name}.log"
    cmd = [
        java_exe,
        *extra_jvm_args,
        "-jar",
        str(jar_path),
        f"--spring.profiles.active={profiles}",
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(jar_path.parent.parent),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    combined = proc.stdout
    if proc.stderr.strip():
        combined += "\n" + proc.stderr
    out_file.write_text(combined, encoding="utf-8")
    if proc.returncode != 0:
        raise RuntimeError(f"Run failed for {app_name}/{variant_name} (exit {proc.returncode}): {out_file}")
    print(f"  Captured {app_name}/{variant_name}.log ({len(combined.splitlines())} lines)", flush=True)
    return out_file


def main() -> None:
    java_exe, mvn_exe = _find_java_and_mvn()
    env = os.environ.copy()
    jdk25_home = Path(r"C:\Program Files\Java\jdk-25")
    if jdk25_home.exists():
        env["JAVA_HOME"] = str(jdk25_home)

    apps = [
        ("orders-boot2", ["-Dnet.bytebuddy.experimental=true"]),
        ("orders-boot3", []),
    ]

    records: list[str] = []
    for app_name, jvm_args in apps:
        app_dir = APPS_DIR / app_name
        jar_path = _build_app(app_dir, mvn_exe, env)
        out_dir = REAL_DIR / app_name
        for variant_name, profiles in VARIANTS:
            _run_variant(app_name, jar_path, variant_name, profiles, java_exe, jvm_args, out_dir, env)
            records.append(f"- `{app_name}/{variant_name}.log`: `java {' '.join(jvm_args)} -jar target/{jar_path.name} --spring.profiles.active={profiles}`".replace("  ", " "))

    readme = REAL_DIR / "README.md"
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    readme_text = (
        "# Real Captured SQL & Hibernate Logs\n\n"
        f"Captured on {now} by `scripts/capture_real_logs.py`.\n\n"
        "- **JDK:** Java 25.0.1 (`C:\\Program Files\\Java\\jdk-25`)\n"
        "- **`orders-boot2`:** Spring Boot 2.7.18, Hibernate ORM 5.6.15.Final, `--release 8`, `-Dnet.bytebuddy.experimental=true`, H2 2.1.214 (PostgreSQL mode)\n"
        "- **`orders-boot3`:** Spring Boot 3.4.1, Hibernate ORM 6.6.4.Final, `--release 17`, H2 2.3.232 (PostgreSQL mode)\n\n"
        "## Captured Files\n\n"
        + "\n".join(records)
        + "\n"
    )
    readme.write_text(readme_text, encoding="utf-8")
    print("Done capturing all real logs.")


if __name__ == "__main__":
    main()

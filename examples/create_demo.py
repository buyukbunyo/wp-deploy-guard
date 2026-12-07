"""Create a small synthetic WordPress-like fixture. Never writes to real sites."""
from pathlib import Path

base = Path(__file__).parent / "demo"
base.mkdir(exist_ok=False)
for env in ("source", "target"):
    root = base / env
    for folder in ("wp-admin", "wp-includes", "wp-content/plugins/demo"):
        (root / folder).mkdir(parents=True, exist_ok=True)
    (root / "wp-includes/version.php").write_text("<?php // Synthetic marker\n", encoding="utf-8")
    (root / "wp-content/plugins/demo/demo.php").write_text(f"<?php // Synthetic {env}\n", encoding="utf-8")
(base / "source/wp-content/plugins/demo/new.txt").write_text("new\n", encoding="utf-8")
(base / "target/obsolete.txt").write_text("obsolete\n", encoding="utf-8")
print(f"Synthetic fixture created in {base}")

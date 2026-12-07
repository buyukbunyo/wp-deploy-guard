# WP Deploy Guard report

Scope: wordpress

- missing_on_target: 1
- extra_on_target: 1
- modified: 1
- unchanged: 1
- Unexpected skips: False

```json
{
  "schema_version": 1,
  "kind": "comparison",
  "scope": "wordpress",
  "custom_excludes": [],
  "summary": {
    "missing_on_target": 1,
    "extra_on_target": 1,
    "modified": 1,
    "unchanged": 1
  },
  "unexpected_skips": false,
  "source_skipped": [],
  "target_skipped": [],
  "changes": [
    {
      "path": "obsolete.txt",
      "status": "extra_on_target",
      "risk": "normal",
      "source": null,
      "target": {
        "size": 10,
        "sha256": "9d6d396ca44b448e1ebfa83e21b58d7e717745fc1f3d022c66d65a2d7d75d727"
      }
    },
    {
      "path": "wp-content/plugins/demo/demo.php",
      "status": "modified",
      "risk": "review",
      "source": {
        "size": 27,
        "sha256": "25d7e7f47fedf024b4e215188ed8c6fbb08038c183385a77880977cb604fb02c"
      },
      "target": {
        "size": 27,
        "sha256": "fd58d958154b2361cc322a636d7de6c4688ce9ad87fc117c6aba6739f322330f"
      }
    },
    {
      "path": "wp-content/plugins/demo/new.txt",
      "status": "missing_on_target",
      "risk": "review",
      "source": {
        "size": 5,
        "sha256": "9f5d1ba48d2fd5c3aaa39bad078e9a929f1d292511f8febc308def37c3840ab2"
      },
      "target": null
    }
  ]
}
```

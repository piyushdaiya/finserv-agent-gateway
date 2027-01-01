#!/usr/bin/env python3
"""Offline R1 design requalification; failures are fatal, never skipped."""
import hashlib
import json
import pathlib
import sys
from datetime import datetime
import yaml
from jsonschema import Draft202012Validator, FormatChecker

def strict_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate JSON key")
        out[k] = v
    return out

def read_json(p):
    return json.loads(p.read_text(), object_pairs_hook=strict_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))

class UniqueLoader(yaml.SafeLoader):
    pass

def mapping(loader, node):
    return strict_pairs(loader.construct_pairs(node, deep=True))

UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)

def read_yaml(p):
    return yaml.load(p.read_text(), Loader=UniqueLoader)

def canonical(v):
    return json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")

def main(root):
    manifest = read_json(root / "MANIFEST.json")
    assert manifest["schema_version"] == "finserv-design-manifest/v1"
    for entry in manifest["files"]:
        path = root / entry["path"]
        assert path.resolve().is_relative_to(root.resolve())
        data = path.read_bytes()
        assert len(data) == entry["bytes"] and hashlib.sha256(data).hexdigest() == entry["sha256"], path
    print("MANIFEST_ENTRIES_VERIFIED=" + str(len(manifest["files"])))
    schemas = {}
    for p in sorted((root / "schemas").glob("*.schema.json")):
        s = read_json(p)
        Draft202012Validator.check_schema(s)
        assert s["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert s["$id"] not in schemas
        schemas[s["$id"]] = s
    assert len(schemas) == 22
    print("DRAFT_2020_12_SCHEMAS_VALID=" + str(len(schemas)))
    fixtures = 0
    for p in sorted((root / "test/fixtures").glob("*.json")):
        obj = read_json(p)
        if p.name == "audit-hash-fixture.json":
            prev = "0" * 64
            for c in obj["cases"]:
                b = canonical(c["material"])
                assert c["material"]["previous_event_sha256"] == prev
                assert b == c["canonical_json_utf8"].encode()
                assert hashlib.sha256(b).hexdigest() == c["expected_sha256"]
                prev = c["expected_sha256"]
            print("AUDIT_HASH_FIXTURE_CASES=" + str(len(obj["cases"])))
        else:
            Draft202012Validator(schemas[obj["schema_version"]],
                                 format_checker=FormatChecker()).validate(obj)
            fixtures += 1
    print("SCHEMA_VALID_FIXTURES=" + str(fixtures))
    spec = read_yaml(root / "api/openapi.yaml")
    assert spec["openapi"] == "3.1.2"
    def visit(o):
        if isinstance(o, dict):
            if "$ref" in o:
                ref = o["$ref"]
                if ref.startswith("#/"):
                    target = spec
                    for key in ref[2:].split("/"):
                        target = target[key.replace("~1", "/").replace("~0", "~")]
                else:
                    f = (root / "api" / ref).resolve()
                    assert f.is_relative_to(root.resolve())
                    assert read_json(f)["$id"] in schemas
            for v in o.values():
                visit(v)
        elif isinstance(o, list):
            for v in o:
                visit(v)
    visit(spec)
    print("OPENAPI_YAML_AND_REFERENCE_RESOLUTION=PASS (not full semantic validator)")
    cases = {}
    for p in sorted((root / "test/contracts").glob("*.yaml")):
        for case in read_yaml(p)["cases"]:
            assert case["id"] not in cases and case["requirement"]
            cases[case["id"]] = case["requirement"]
    assert len(cases) == 76
    print("MANDATORY_ACCEPTANCE_CASES_INVENTORIED=76 (not executed)")
    for p in (root / ".github/workflows").glob("*.yml"):
        read_yaml(p)
    read_yaml(root / "security/standards-baseline.yaml")
    print("BASELINE_CONTRACT_REQUALIFICATION=PASS")

if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve())

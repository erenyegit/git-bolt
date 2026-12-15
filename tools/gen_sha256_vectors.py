#!/usr/bin/env python3
"""Generate vectors/v1-sha256.json: git-bolt-blake3-v1 conformance vectors for SHA-256 repositories.

Git object IDs are computed here with hashlib. Expected canonical bytes and digests are computed from
SPEC.md §2 with the repo's pure-Python BLAKE3 (tools/blake3_ref.py, via gen_c9_vectors.py), not by
running the Rust code, so the vectors remain an independent check on the Rust implementation.

Every fixture is built twice, once with SHA-256 and once with SHA-1 object IDs. Where vectors/v1.json
holds the SHA-1 counterpart, the SHA-1 build must reproduce it exactly, and the relation between the two
digests that SPEC.md §5.1 requires is recorded in `sha1_digest_relation`: equal for the same content,
different when an unasserted gitlink changes from 0x01 || sha1[20] to 0x03 || sha256[32] or a kept
header (here `mergetag`) names a native object ID.
"""
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from gen_c9_vectors import b3_blob, b3_commit, b3_tree, build_canonical_commit  # noqa: E402

PROFILE = "git-bolt-blake3-v1"
GITLINK_TAG = {"sha1": b"\x01", "sha256": b"\x03"}


class Store:
    """In-memory object store for one Git object format."""

    def __init__(self, fmt: str):
        self.fmt = fmt
        self.oid_len = hashlib.new(fmt).digest_size
        self.objects = {}

    def put(self, kind: str, raw: bytes) -> str:
        oid = hashlib.new(self.fmt, f"{kind} {len(raw)}\0".encode() + raw).hexdigest()
        self.objects[oid] = (kind, raw)
        return oid

    def obj(self, oid: str) -> dict:
        kind, raw = self.objects[oid]
        return {"oid": oid, "kind": kind, "raw_hex": raw.hex()}

    def tree(self, *entries) -> str:
        return self.put("tree", b"".join(mode + b" " + name + b"\x00" + bytes.fromhex(oid) for mode, name, oid in entries))

    def canonical_tree(self, oid: str) -> bytes:
        kind, raw = self.objects[oid]
        assert kind == "tree"
        out, i = b"", 0
        while i < len(raw):
            sp = raw.index(b" ", i)
            nul = raw.index(b"\x00", sp)
            mode, name = raw[i:sp].lstrip(b"0") or b"0", raw[sp + 1:nul]
            target = raw[nul + 1:nul + 1 + self.oid_len]
            i = nul + 1 + self.oid_len
            if mode == b"40000":
                tagged = b3_tree(self.canonical_tree(target.hex()))
            elif mode == b"160000":
                tagged = GITLINK_TAG[self.fmt] + target
            else:
                tagged = b3_blob(self.objects[target.hex()][1])
            out += mode + b" " + name + b"\x00" + tagged
        return out

    def canonical_commit(self, oid: str):
        kind, raw = self.objects[oid]
        assert kind == "commit"
        lines = raw.split(b"\n\n", 1)[0].split(b"\n")
        tree_b3 = b3_tree(self.canonical_tree(lines[0][len(b"tree "):].decode()))
        parents = [b3_commit(self.canonical_commit(l[len(b"parent "):].decode())[0]) for l in lines[1:] if l.startswith(b"parent ")]
        return build_canonical_commit(tree_b3, parents, raw), tree_b3


def fixtures(fmt: str):
    """The v1.json fixtures, rebuilt with `fmt` object IDs."""
    s = Store(fmt)
    n = {}
    n["blob_hello"] = s.put("blob", b"hello git-bolt\n")
    n["blob_sh"] = s.put("blob", b"#!/bin/sh\necho ok\n")
    n["blob_link"] = s.put("blob", b"a-file")
    n["blob_leaf"] = s.put("blob", b"nested leaf\n")
    n["tree_hello"] = s.tree((b"100644", b"hello.txt", n["blob_hello"]))
    n["tree_leaf"] = s.tree((b"100644", b"leaf.txt", n["blob_leaf"]))
    n["tree_nested"] = s.tree((b"100755", b"a-file", n["blob_sh"]), (b"040000", b"a", n["tree_leaf"]), (b"120000", b"a0", n["blob_link"]))
    alice0 = b"author Alice <alice@example.org> 1795850000 +0000\ncommitter Alice <alice@example.org> 1795850000 +0000\n"
    n["root"] = s.put("commit", b"tree " + n["tree_hello"].encode() + b"\n" + alice0 + b"\nroot commit\n")
    n["feature"] = s.put("commit", b"tree " + n["tree_nested"].encode() + b"\nparent " + n["root"].encode() + b"\n"
                         b"author Bob <bob@example.org> 1795850100 +0000\ncommitter Bob <bob@example.org> 1795850100 +0000\n\nfeature branch\n")
    merge_headers = (b"tree " + n["tree_nested"].encode() + b"\nparent " + n["root"].encode() + b"\nparent " + n["feature"].encode() + b"\n"
                     b"author Alice <alice@example.org> 1795850200 +0000\ncommitter Alice <alice@example.org> 1795850200 +0000\n")
    n["merge"] = s.put("commit", merge_headers + b"\nmerge feature\n")
    # The mergetag object line names a native object ID: 40 hex in v1.json, 64 hex here.
    fake_tag_target = b"1" * (2 * s.oid_len)
    n["merge_tag"] = s.put("commit", merge_headers + b"mergetag object " + fake_tag_target + b"\n type commit\n tag v0.1\n\nmerge feature\n")
    sub = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"[: 2 * s.oid_len]
    n["tree_gitlink"] = s.tree((b"100644", b"hello.txt", n["blob_hello"]), (b"160000", b"sub", sub))
    n["gitlink"] = s.put("commit", b"tree " + n["tree_gitlink"].encode() + b"\n"
                         b"author Alice <alice@example.org> 1795850300 +0000\ncommitter Alice <alice@example.org> 1795850300 +0000\n\nwith legacy submodule\n")
    return s, n


BLOBS = ["blob_hello", "blob_sh", "blob_link", "blob_leaf"]
TREES = ["tree_hello", "tree_leaf", "tree_nested"]
# (id, target, objects, description, v1.json counterpart, sha1_digest_relation)
SPECS = [
    ("blob_hello_sha256", "blob_hello", ["blob_hello"],
     "Regular UTF-8 blob in a SHA-256 repository; same bytes as v1 blob_hello", "blob_hello", "equal"),
    ("tree_nested_sort_and_modes_sha256", "tree_nested", ["blob_sh", "blob_link", "blob_leaf", "tree_leaf", "tree_nested"],
     "Nested tree (sort order, 040000 -> 40000, 100755, 120000) with 32-byte entry IDs; same content as v1 tree_nested_sort_and_modes",
     "tree_nested_sort_and_modes", "equal"),
    ("commit_root_trailing_lf_sha256", "root", ["blob_hello", "tree_hello", "root"],
     "Root commit whose tree line carries a 64-hex SHA-256 ID; same content as v1 commit_root_trailing_lf", "commit_root_trailing_lf", "equal"),
    ("commit_merge_two_parents_sha256", "merge", BLOBS + TREES + ["root", "feature", "merge"],
     "Two-parent merge without mergetag; parent order replaced by b3_commit values", None, None),
    ("commit_merge_with_mergetag_sha256", "merge_tag", BLOBS + TREES + ["root", "feature", "merge_tag"],
     "Two-parent merge whose kept mergetag header names a 64-hex object, so its canonical bytes differ from v1 commit_merge_with_mergetag",
     "commit_merge_with_mergetag", "differs"),
    ("commit_gitlink_legacy_sha256", "gitlink", ["blob_hello", "tree_gitlink", "gitlink"],
     "Commit with an unasserted submodule gitlink encodes 0x03 || sha256[32]; differs from v1 commit_gitlink_legacy_sha1",
     "commit_gitlink_legacy_sha1", "differs"),
]


def expected(s: Store, oid: str):
    kind, raw = s.objects[oid]
    if kind == "blob":
        return raw, b3_blob(raw), None
    if kind == "tree":
        canon = s.canonical_tree(oid)
        return canon, b3_tree(canon), None
    canon, tree_b3 = s.canonical_commit(oid)
    return canon, b3_commit(canon), tree_b3


def main():
    root = pathlib.Path(__file__).parent.parent
    v1 = {v["id"]: v for v in json.loads((root / "vectors" / "v1.json").read_text())["vectors"]}
    s256, n256 = fixtures("sha256")
    s1, n1 = fixtures("sha1")

    vectors = []
    for vid, target, objs, desc, sha1_id, relation in SPECS:
        canon, digest, tree_b3 = expected(s256, n256[target])
        v = {
            "id": vid,
            "description": desc,
            "profile": PROFILE,
            "target_kind": s256.objects[n256[target]][0],
            "target_oid": n256[target],
            "objects": [s256.obj(n256[o]) for o in objs],
            "expected_canonical_hex": canon.hex(),
            "expected_digest": digest.hex(),
        }
        if tree_b3 is not None:
            v["expected_tree_digest"] = tree_b3.hex()
        canon1, digest1, _ = expected(s1, n1[target])
        if sha1_id is not None:
            ref = v1[sha1_id]
            assert ref["target_sha1"] == n1[target], f"{vid}: SHA-1 rebuild does not reproduce v1 {sha1_id}"
            assert (ref["expected_canonical_hex"], ref["expected_digest"]) == (canon1.hex(), digest1.hex()), f"{vid}: v1 {sha1_id} mismatch"
            assert (digest == digest1) == (relation == "equal"), f"{vid}: digest relation is not {relation}"
            v["sha1_vector"] = sha1_id
            v["sha1_digest_relation"] = relation
        else:
            assert digest == digest1, f"{vid}: SHA-1 twin must have the same digest"
        vectors.append(v)

    alice0 = b"author Alice <alice@example.org> 1795850000 +0000\ncommitter Alice <alice@example.org> 1795850000 +0000\n"
    rejects = [
        {
            "id": "reject_commit_sha1_length_tree_oid_sha256",
            "description": "Commit in a SHA-256 repository whose tree line carries a 40-hex ID must be rejected",
            "kind": "commit",
            "raw_hex": (b"tree " + n1["tree_hello"].encode() + b"\n" + alice0 + b"\nroot commit\n").hex(),
        },
        {
            "id": "reject_tree_entry_truncated_oid_sha256",
            "description": "SHA-256 tree whose only entry carries a 20-byte ID must be rejected",
            "kind": "tree",
            "raw_hex": (b"100644 hello.txt\x00" + bytes.fromhex(n1["blob_hello"])).hex(),
        },
    ]

    v1_doc = json.loads((root / "vectors" / "v1.json").read_text())
    doc = {
        "schema_version": 1,
        "profile": PROFILE,
        "object_format": "sha256",
        "header_algorithm_token": v1_doc["header_algorithm_token"],
        "context_strings": v1_doc["context_strings"],
        "vectors": vectors,
        "reject_vectors": rejects,
    }
    path = root / "vectors" / "v1-sha256.json"
    path.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {path.relative_to(root)}: {len(vectors)} vectors + {len(rejects)} rejects")


if __name__ == "__main__":
    main()

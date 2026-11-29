"""Known-answer and edge-case tests (28 Nov 2026), aimed at mutation-testing survivors.

The exhaustive tests prove the proofs are self-consistent; they can't catch a change that is
consistent with itself (for example, swapping the 0x00/0x01 domain-separation prefixes). These
pin the implementation to RFC 6962's published Merkle roots, so it agrees with Certificate
Transparency, not only with itself."""
import io, contextlib
import pytest
from auditlog import merkle, cli
from auditlog.log import AuditLog, Checkpoint, verify_checkpoint

# The RFC 6962 reference leaves and roots (as used by the Certificate Transparency test suites)
RFC_LEAVES = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
              bytes(range(0x50, 0x58)), bytes(range(0x60, 0x70))]
RFC_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]

@pytest.mark.parametrize("n", range(1, 9))
def test_roots_match_rfc6962_reference(n):
    assert merkle.merkle_root(RFC_LEAVES[:n]).hex() == RFC_ROOTS[n - 1]

def test_empty_tree_and_domain_separation():
    assert merkle.merkle_root([]).hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # SHA-256("")
    assert merkle.leaf_hash(b"").hex() == RFC_ROOTS[0]                     # SHA-256(0x00)
    a, b = merkle.leaf_hash(b"a"), merkle.leaf_hash(b"b")
    assert merkle.node_hash(a, b) != merkle.node_hash(b, a)
    assert merkle.leaf_hash(a + b) != merkle.node_hash(a, b)              # a leaf can't pose as a node

def test_split_point_and_power_of_two_helpers():
    assert [merkle._k(n) for n in (2, 3, 4, 5, 8, 9, 16, 17)] == [1, 2, 2, 4, 4, 8, 8, 16]
    assert [x for x in range(0, 17) if merkle._is_pow2(x)] == [1, 2, 4, 8, 16]

L = [f"e{i}".encode() for i in range(7)]

def test_inclusion_rejects_wrong_position_size_proof_and_root():
    root = merkle.merkle_root(L)
    p = merkle.inclusion_proof(L, 3)
    leaf = merkle.leaf_hash(L[3])
    assert merkle.verify_inclusion(leaf, 3, 7, p, root)
    assert not merkle.verify_inclusion(leaf, 2, 7, p, root)               # wrong index
    assert not merkle.verify_inclusion(leaf, 3, 7, p[:-1], root)          # proof too short
    assert not merkle.verify_inclusion(leaf, 3, 7, p + [root], root)      # proof too long
    assert not merkle.verify_inclusion(leaf, 3, 7, p, bytes(32))          # wrong root
    for m, n in ((-1, 7), (7, 7), (0, 0)):
        assert not merkle.verify_inclusion(leaf, m, n, p, root)
    for m in (-1, 7):
        with pytest.raises(IndexError):
            merkle.inclusion_proof(L, m)
    assert merkle.inclusion_proof(L[:1], 0) == []
    assert merkle.verify_inclusion(merkle.leaf_hash(L[0]), 0, 1, [], merkle.merkle_root(L[:1]))

def test_inclusion_proof_lengths_are_exact():
    assert [len(merkle.inclusion_proof(L, m)) for m in range(7)] == [3, 3, 3, 3, 3, 3, 2]

def test_consistency_edges():
    new = merkle.merkle_root(L)
    old3, old4 = merkle.merkle_root(L[:3]), merkle.merkle_root(L[:4])
    p3, p4 = merkle.consistency_proof(L, 3), merkle.consistency_proof(L, 4)
    assert merkle.verify_consistency(3, 7, p3, old3, new)
    assert merkle.verify_consistency(4, 7, p4, old4, new)                 # power-of-two old size
    assert merkle.verify_consistency(0, 7, [], b"", new)                  # empty tree is consistent with anything
    assert not merkle.verify_consistency(8, 7, p3, old3, new)             # old larger than new
    assert merkle.verify_consistency(7, 7, [], new, new)
    assert not merkle.verify_consistency(7, 7, [new], new, new)           # same size needs an empty proof
    assert not merkle.verify_consistency(7, 7, [], old3, new)
    assert not merkle.verify_consistency(3, 7, [], old3, new)             # empty proof, non-power-of-two
    assert not merkle.verify_consistency(3, 7, p3, old3, bytes(32))       # wrong new root
    assert not merkle.verify_consistency(3, 7, p3[:-1], old3, new)        # truncated proof
    assert not merkle.verify_consistency(3, 7, p3 + [new], old3, new)     # padded proof
    assert merkle.consistency_proof(L, 7) == []
    assert [len(merkle.consistency_proof(L, m)) for m in range(1, 7)] == [3, 2, 4, 1, 4, 3]
    for m in (0, 8):
        with pytest.raises(ValueError):
            merkle.consistency_proof(L, m)

def test_log_indices_checkpoint_bytes_and_seed():
    log = AuditLog(bytes(32))
    assert [log.append(x) for x in L[:3]] == [0, 1, 2]
    cp = log.checkpoint()
    assert cp.tree_size == 3 and cp.root == merkle.merkle_root(L[:3]) == log.root()
    assert cp.signed_bytes() == (3).to_bytes(8, "big") + cp.root
    assert verify_checkpoint(cp, log.public_key) and len(log.public_key) == 32
    assert not verify_checkpoint(Checkpoint(4, cp.root, cp.signature), log.public_key)   # size is signed too
    assert not verify_checkpoint(cp, b"short")
    assert log.inclusion_proof(1) == merkle.inclusion_proof(L[:3], 1)
    assert log.consistency_proof(2) == merkle.consistency_proof(L[:3], 2)
    for bad in (bytes(31), bytes(33)):
        with pytest.raises(ValueError):
            AuditLog(bad)

def test_cli_demo_output():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert cli.demo() == 0
    lines = buf.getvalue().splitlines()
    log = AuditLog(bytes(range(32)))
    for msg in ["login alice", "grant admin", "delete record 42", "export data"]:
        log.append(msg.encode())
    assert lines == [
        f"appended 4 entries; root={log.root().hex()[:16]}...",
        "checkpoint signature verifies: True",
        "inclusion proof for entry 2 (2 hashes) verifies: True",
        "tampered entry verifies (should be False): False",
    ]


def test_a_proof_never_verifies_against_another_trees_real_size_and_root():
    """Exhaustive to 24 leaves: a proof built for one tree never verifies against the genuine
    (size, root) of any other tree, which is what a signed checkpoint provides. (Size and root are
    only meaningful together; that is why checkpoints sign both.)"""
    E = [bytes([i]) for i in range(28)]
    roots = {n: merkle.merkle_root(E[:n]) for n in range(1, 28)}
    for n in range(1, 25):
        for i in range(n):
            p = merkle.inclusion_proof(E[:n], i)
            for n2 in range(i + 1, 28):
                if n2 != n and merkle.inclusion_proof(E[:n2], i) != p:
                    assert not merkle.verify_inclusion(merkle.leaf_hash(E[i]), i, n2, p, roots[n2])
        for m in range(1, n):
            p = merkle.consistency_proof(E[:n], m)
            for n2 in range(m + 1, 28):
                if n2 != n and merkle.consistency_proof(E[:n2], m) != p:
                    assert not merkle.verify_consistency(m, n2, p, roots[m], roots[n2])

def test_rfc9162_proof_longer_than_tree_depth_is_rejected():
    root = merkle.merkle_root(L[:2])
    p = merkle.inclusion_proof(L[:2], 0)
    assert merkle.verify_inclusion(merkle.leaf_hash(L[0]), 0, 2, p, root)
    assert not merkle.verify_inclusion(merkle.leaf_hash(L[0]), 0, 2, p + [root], root)
    assert not merkle.verify_inclusion(merkle.leaf_hash(L[0]), 0, 1, [root], merkle.leaf_hash(L[0]))


def test_empty_proof_only_proves_a_one_entry_tree():
    """RFC 9162 2.1.3.2 requires sn to reach 0. Before 28 Nov 2026 the verifier checked fn instead,
    so an empty proof with root = H(leaf) "proved" the leaf was entry 0 of a tree of ANY size.
    Not exploitable where size and root come from a signed checkpoint (see the exhaustive test
    above), but it was a deviation from the RFC, now fixed and pinned here."""
    leaf = merkle.leaf_hash(b"only entry")
    assert merkle.verify_inclusion(leaf, 0, 1, [], leaf)
    for n in (2, 3, 8, 1000):
        assert not merkle.verify_inclusion(leaf, 0, n, [], leaf)

"""Storage invariants independent of the Firestore client."""

from unittest.mock import Mock

import pytest

from service import chain_store as cs


@pytest.fixture
def history(monkeypatch):
    docs = {}
    collection = Mock(read=docs.get, write=Mock(side_effect=docs.__setitem__))
    chain = cs.SegmentedChain(collection, "entries")
    entries = [{"entry_hash": str(i)} for i in range(4)]
    monkeypatch.setattr(cs, "SEGMENT_MAX_BYTES", cs.sizeof(entries[0]) * 2)
    index = chain.append_from(cs.new_index(), entries)
    return chain, index, entries, docs


def test_rollover_rewrites_only_the_old_tail_and_the_new_segment(history):
    chain, index, entries, docs = history
    chain.collection.write.reset_mock()
    updated = chain.append_from(index, entries + [{"entry_hash": "4"}])
    assert [call.args[0] for call in chain.collection.write.call_args_list] == [
        "entries-000001", "entries-000002"]
    assert chain.read_all(updated)[:-1] == entries


@pytest.mark.parametrize("delta", [-1, 1])
def test_interior_length_must_match_even_with_uncommitted_tail(history, delta):
    chain, index, entries, docs = history
    first = docs["entries-000000"]["items"]
    if delta < 0:
        first.pop()
    else:
        first.append(entries[0])
    docs["entries-000001"]["items"].append({"entry_hash": "4"})
    with pytest.raises(cs.ChainStoreError):
        chain.read_all(index)


@pytest.mark.parametrize("change", [
    {"segment": 0}, {"field": "journal"}, {"start": 1}, {"items": "ab"},
])
def test_document_must_match_index(history, change):
    chain, index, _, docs = history
    docs["entries-000001"].update(change)
    with pytest.raises(cs.ChainStoreError):
        chain.read_all(index)


@pytest.mark.parametrize("change", [
    {"count": -1}, {"segments": 0}, {"boundaries": [0, 0]},
    {"boundaries": [1, 2]}, {"boundaries": [0, 4]}, {"head": "other"},
])
def test_inconsistent_index_is_refused(history, change):
    chain, index, _, _ = history
    with pytest.raises(cs.ChainStoreError):
        chain.read_all({**index, **change})


def test_append_clears_uncommitted_suffix_on_rollover(history):
    chain, index, entries, docs = history
    docs["entries-000001"]["items"].append({"entry_hash": "discard"})
    assert chain.read_all(index) == entries
    updated_entries = entries + [{"entry_hash": "4"}]
    updated = chain.append_from(index, updated_entries)
    assert chain.read_all(updated) == updated_entries


@pytest.mark.parametrize("bad", [{"head": None}, {"tail_bytes": -1}, {"tail_bytes": True}])
def test_nonempty_index_needs_head_and_valid_tail(history, bad):
    chain, index, _, _ = history
    with pytest.raises(cs.ChainStoreError):
        chain.read_all({**index, **bad})

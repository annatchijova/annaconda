"""A case changes only on a successful store operation."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from copy import deepcopy

import pytest

from agent import mission as mem
from service.case_store import ConcurrentModificationError, MemoryCaseStore


@pytest.fixture
def store():
    db = MemoryCaseStore()
    db.create_case("C", {"hostname": "host"}, "op")
    return db


def test_return_values_and_inputs_are_detached(store):
    host = {"hostname": "original"}
    created = store.create_case("B", host, "op")
    host.clear()
    created["host"].clear()
    store.get_case("B")["host"].clear()
    for row in store.list_cases():
        row["host"].clear()
    assert store.get_case("B")["host"] == {"hostname": "original"}
    entry = {"sequence": 0, "entry_hash": "first", "prev_entry_hash": "0" * 64}
    result = store.apply_run("B", [entry], [], [])
    entry.clear()
    result["entries"].clear()
    assert store.get_case("B")["entries"][0]["entry_hash"] == "first"


def test_failed_cycle_cannot_replace_the_mission(store):
    entry = {"sequence": 0, "entry_hash": "first", "prev_entry_hash": "0" * 64}
    before = deepcopy(store.apply_run("C", [entry], [], []))
    mission = mem.new_mission("C")
    mem.add_hypothesis(mission, actor="op", text="discard")
    with pytest.raises(ConcurrentModificationError):
        store.apply_cycle("C", [entry], [{"verdict_state": "BENIGN_HIGH"}], [], mission)
    assert store.get_case("C") == before


def test_failed_run_cannot_partially_append(store):
    before = deepcopy(store.get_case("C"))
    with pytest.raises(AttributeError):
        store.apply_run("C", [], [None], [])
    assert store.get_case("C") == before


@pytest.mark.parametrize("cycle", [True, False])
def test_two_mission_writers_have_one_winner(store, cycle):
    ready = Barrier(2)

    def save(text):
        mission = store.get_case("C")["mission"]
        ready.wait(timeout=5)
        mem.add_hypothesis(mission, actor="op", text=text)
        try:
            if cycle:
                store.apply_cycle("C", [], [], [], mission)
            else:
                store.save_mission("C", mission)
        except ConcurrentModificationError:
            return False
        mission["journal"].clear()
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(save, ["left", "right"])) == 1
    saved = store.get_case("C")["mission"]
    assert len(saved["journal"]) == 1
    assert mem.verify_mission(saved)["memory_ok"]


def test_duplicate_create_preserves_existing_case(store):
    with pytest.raises(ConcurrentModificationError):
        store.create_case("C", {}, "other")
    assert store.get_case("C")["examiner_id"] == "op"


def test_validating_an_iterator_does_not_consume_its_entries(store):
    row = {"sequence": 0, "entry_hash": "first", "prev_entry_hash": "0" * 64}
    store.apply_run("C", (item for item in [row]),
                    iter([{"verdict_state": "MALICE_HIGH"}]), [])
    assert store.get_case("C")["status"] == "malice"
    assert store.get_case("C")["entries"] == [row]

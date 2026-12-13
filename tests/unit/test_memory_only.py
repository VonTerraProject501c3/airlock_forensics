"""Memory-only analysis (task 4I.18): no copy of an evidence file stays on the output drive.

In the 2026-11-29 review the analyst asked for analysis without copies: files read into memory,
screened, hashed and described, then discarded, keeping only the records. The tmpfs mount needs
root, so these tests replace it with a plain folder and check what is left behind.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from test_module_images import (
    IMAGES,
    LlamaStub,
    media_ctx,
    run_dir,
    stage_inventory,
    stub_llm,
)

from forensic_analyze import memonly
from forensic_analyze.modules import images

__all__ = ["run_dir", "stub_llm"]


@pytest.fixture
def fake_mount(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[tuple[str, Any]]]:
    calls: list[tuple[str, Any]] = []
    monkeypatch.setattr(memonly, "_mount", lambda p, size: calls.append(("mount", (p, size))))
    monkeypatch.setattr(memonly, "_umount", lambda p: calls.append(("umount", p)))
    yield calls


def test_budget_and_batches() -> None:
    assert memonly.budget_bytes(64 * memonly.GIB) == memonly.MAX_BUDGET  # capped at 16 GiB
    assert memonly.budget_bytes(8 * memonly.GIB) == 2 * memonly.GIB
    assert memonly.budget_bytes(0) == memonly.MIN_BUDGET
    assert memonly.per_file_bytes(2 * memonly.GIB) == memonly.GIB
    assert memonly.batches_by_bytes([5, 5, 5, 1, 9], 10, 64) == [[0, 1], [2, 3], [4]]
    assert memonly.batches_by_bytes([1, 1, 1], 100, 2) == [[0, 1], [2]]


def test_the_ram_folder_is_emptied_and_unmounted(tmp_path: Path) -> None:
    calls: list[str] = []
    target = tmp_path / ".pending"

    def mount(_p: Path, _s: int) -> None:
        calls.append("mount")

    def umount(_p: Path) -> None:
        calls.append("umount")

    with (
        pytest.raises(RuntimeError),
        memonly.ram_folder(target, 1024, mount=mount, umount=umount),
    ):
        (target / "copy.bin").write_bytes(b"x")
        (target / "sub").mkdir()
        raise RuntimeError("the step failed")
    assert calls == ["mount", "umount"] and not target.exists()


def test_images_in_memory_keep_no_copy_and_are_still_described(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch, stub_llm: LlamaStub, fake_mount: list
) -> None:
    stage_inventory(run_dir, IMAGES, monkeypatch)
    ctx, rows = media_ctx(
        run_dir, "images", options={"preset": "standard", "memory_only": True,
                                    "memory_spill": "temp"}
    )  # fmt: skip
    res = images.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert res.counts["cleared"] == 2
    export = ctx.workdir / "export"
    left = [p for p in export.rglob("*") if p.is_file()] if export.exists() else []
    assert left == []  # no copy kept, cleared ones included
    assert [c[0] for c in fake_mount] == ["mount", "umount"]
    assert fake_mount[0][1][0] == export / ".pending"
    described = [r for r in rows if r["artifact_type"].startswith("ai_")
                 and r["derivation"] == "ai_generated"]  # fmt: skip
    assert len({r["path"] for r in described}) >= 2  # the cleared pictures were described
    (summary,) = [r for r in rows if r["artifact_type"] == "memory_only_summary"]
    assert "no copy is kept" in summary["message"]


@pytest.mark.parametrize("spill", ["temp", "skip"])
def test_a_file_too_big_for_memory(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch, stub_llm: LlamaStub, fake_mount: list,
    spill: str,
) -> None:  # fmt: skip
    stage_inventory(run_dir, IMAGES, monkeypatch)
    monkeypatch.setattr(memonly, "per_file_bytes", lambda _b: 400)  # landscape.png is 1,371 bytes
    ctx, rows = media_ctx(
        run_dir, "images",
        options={"preset": "standard", "memory_only": True, "memory_spill": spill},
    )  # fmt: skip
    res = images.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    export = ctx.workdir / "export"
    assert not [p for p in export.rglob("*") if p.is_file()] if export.exists() else True
    if spill == "temp":
        assert res.counts["memory_spilled"] == 1
        assert not (export / ".pending-spill").exists()  # the temporary copy is gone
    else:
        assert res.counts["memory_left_out"] == 1
        (row,) = [r for r in rows if r["artifact_type"] == "image_not_analysed"]
        assert row["path"].endswith("landscape.png") and "leave such files out" in row["message"]


@pytest.mark.parametrize("spill", ["temp", "skip"])
def test_hash_step_memory_plan(
    tmp_path: Path, fake_mount: list, spill: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The hash step's copies go to memory too; a file too big for it follows the choice."""
    # A fixed budget: free memory changes between this test's sum and the plan's own reading.
    monkeypatch.setattr(memonly, "budget_bytes", lambda available=None: 2 * memonly.GIB)
    import contextlib  # noqa: PLC0415
    from collections import Counter  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    from forensic_analyze.modules import malware  # noqa: PLC0415

    big = memonly.per_file_bytes(memonly.budget_bytes()) + 1
    items = [
        malware._Item({"path": "/small"}, carved=False, size=10),
        malware._Item({"path": "/big"}, carved=False, size=big),
        malware._Item({"path": "/carved"}, carved=True, size=big),  # already on the drive
    ]
    counts: Counter[str] = Counter()
    ctx = SimpleNamespace(
        options={"memory_only": True, "memory_spill": spill}, log=lambda *_a, **_k: None
    )
    with contextlib.ExitStack() as stack:
        cap = malware._memory_plan(ctx, items, counts, tmp_path / ".pending", stack)  # type: ignore[arg-type]
        assert cap <= malware.BATCH_BYTES and fake_mount[0][0] == "mount"
    assert fake_mount[-1][0] == "umount"
    assert not items[0].spill and not items[0].error and not items[2].spill
    if spill == "temp":
        assert items[1].spill and counts["memory_spilled"] == 1
    else:
        assert "left out as chosen" in items[1].error and counts["memory_left_out"] == 1
    plain = SimpleNamespace(options={})
    with contextlib.ExitStack() as stack:
        assert malware._memory_plan(plain, items, Counter(), tmp_path, stack) == malware.BATCH_BYTES  # type: ignore[arg-type]

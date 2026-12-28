"""Identical processes that share work.

A pool gives each job to whoever is free. Which member did it says nothing then, so the job
belongs to the pool. Other processes only look identical: what every good run does in the same
member stays there.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import replace

from .identity import Key, Role

_MOVING_SHARE = 0.25  # of the jobs that not everybody does. Two workers and two runs give 0.5 on average.

Job = tuple[str, str]  # operation and path
Workers = dict[Job, list[frozenset[int]]]  # job -> the members that did it, for each run in which not all of them did


class Pools:
    def __init__(self, roles: list[Role], runs: Sequence[Iterable[Key]]):
        """Adds one role for each pool to `roles`."""
        self._pool: dict[int, int] = {}  # member -> role of its pool
        self._own: dict[int, frozenset[Job]] = {}  # member -> jobs that stay with the members
        groups: dict[tuple[object, ...], list[int]] = {}
        for role in roles:
            groups.setdefault((id(role.parent), role.kind, role.image, role.arguments), []).append(role.number)
        twins = {number: group[0] for group in groups.values() if len(group) > 1 for number in group}
        workers = _workers(twins, runs) if twins else {}
        for group in groups.values():
            if len(group) > 1:
                self._share(roles, group, workers.get(group[0], {}))

    def __bool__(self) -> bool:
        return bool(self._pool)

    def __call__(self, key: Key) -> Key:
        pool = self._pool.get(key.role)
        return key if pool is None or key[1:] in self._own[key.role] else key._replace(role=pool)

    def _share(self, roles: list[Role], group: list[int], jobs: Workers) -> None:
        moving = sum(len(set(seen)) > 1 for seen in jobs.values())
        divided = sum(len(seen) > 1 for seen in jobs.values())
        if moving <= _MOVING_SHARE * divided:
            return
        first = roles[group[0]]
        pool = replace(first, number=len(roles), name=f"{first.name} (any of them)")
        roles.append(pool)
        own = frozenset(job for job, seen in jobs.items() if not seen)
        for member in group:
            self._pool[member] = pool.number
            self._own[member] = own


def _workers(twins: dict[int, int], runs: Sequence[Iterable[Key]]) -> dict[int, Workers]:
    found: dict[int, Workers] = {}
    for run in runs:
        done: dict[tuple[int, Job], set[int]] = {}
        everybody: dict[int, set[int]] = {}  # in this run, another one can have more of them
        for key in run:
            if key.role in twins:
                group = twins[key.role]
                done.setdefault((group, key[1:]), set()).add(key.role)
                everybody.setdefault(group, set()).add(key.role)
        for (group, job), members in done.items():
            seen = found.setdefault(group, {}).setdefault(job, [])
            if members != everybody[group]:
                seen.append(frozenset(members))
    return found

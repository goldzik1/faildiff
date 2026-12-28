"""Identical processes that share work.

A pool gives each job to whoever is free. Which member did it says nothing then, so the job
belongs to the pool, and so does a process that a member starts for it. Other processes only look
identical: what every good run does in the same member stays there.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import replace

from .identity import Key, Role, title_of
from .normalize import VOLATILE

_MOVING_SHARE = 0.25  # of the jobs that not everybody does. Two workers and two runs give 0.5 on average.
_NUMBER = re.compile(rf"{VOLATILE}|\d+")  # each worker can have a number, a port or a handle of its own

Job = tuple[str, str]  # operation and path
Workers = dict[Job, list[frozenset[int]]]  # job -> the members that did it, for each run in which not all of them did


class Pools:
    def __init__(self, roles: list[Role], runs: Sequence[Iterable[Key]]):
        """Adds one role for each pool to `roles`. `runs` tell what each process did."""
        self._roles = roles
        self._pool: dict[int, int] = {}  # member -> role of its pool
        self._own: dict[int, frozenset[Job]] = {}  # member -> jobs that stay with the members
        self._helpers: dict[tuple[int, str], dict[str, int]] = {}  # pool and image -> arguments -> role
        groups: dict[tuple[object, ...], list[int]] = {}
        for role in roles:
            arguments = _NUMBER.sub("#", role.arguments)
            groups.setdefault((id(role.parent), role.kind, role.image, arguments), []).append(role.number)
        twins = {number: group[0] for group in groups.values() if len(group) > 1 for number in group}
        workers = _workers(twins, runs) if twins else {}
        for group in groups.values():
            if len(group) > 1:
                self._share(roles, group, workers.get(group[0], {}))

    def __bool__(self) -> bool:
        return bool(self._pool)

    def of(self, role: int) -> int:
        """The pool of a process, or the process itself."""
        return self._pool.get(role, role)

    def __call__(self, key: Key) -> Key:
        pool = self._pool.get(key.role)
        return key if pool is None or key[1:] in self._own[key.role] else key._replace(role=pool)

    def helper(self, parent: int, image: str, arguments: str, name: str) -> int | None:
        """The role of a process that a member has started, the same for all members. None if `parent` is no member."""
        if parent not in self._pool:
            return None
        owner = self._roles[self._pool[parent]]
        known = self._helpers.setdefault((owner.number, image), {})
        if arguments not in known:
            number = len(self._roles)
            self._roles.append(Role(number, "child", image, arguments, owner, title_of(name, owner, len(known))))
            known[arguments] = number
            self._pool[number], self._own[number] = number, frozenset()  # what it starts belongs to the pool as well
        return known[arguments]

    def _share(self, roles: list[Role], group: list[int], jobs: Workers) -> None:
        moving = sum(len(set(seen)) > 1 for seen in jobs.values())
        divided = sum(len(seen) > 1 for seen in jobs.values())
        if moving <= _MOVING_SHARE * divided:
            return
        first = roles[group[0]]
        pool = replace(first, number=len(roles), name=f"{first.name} (any of them)")
        roles.append(pool)
        # Every member starts helpers, and each time for another job.
        own = frozenset(job for job, seen in jobs.items() if not seen and job[0] != "Process Create")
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

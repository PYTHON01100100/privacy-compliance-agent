"""Install the bundled agent skills into the folders agents read them from.

Locations (checked 2026-12-11 against each vendor's documentation):
- Claude Code: ``~/.claude/skills/<name>/SKILL.md`` (personal) or ``<project>/.claude/skills/`` (project).
- Codex and other agents following the shared Agent Skills layout: ``~/.agents/skills/`` (user) or
  ``<project>/.agents/skills/`` (repository). Some OpenAI pages mention ``~/.codex/skills``; use
  ``--dest`` if your version reads another folder.
- Anything else: ``--dest <folder>``.

Adapted in spirit from AliCreating/PDPL ``bin/install.js`` (refuse to overwrite without --force,
remove a symlinked target as a link only). Only bundled SKILL.md folders are copied; nothing is
downloaded and no agent configuration is edited.
"""
from __future__ import annotations

import os
import shutil
from typing import Dict, List, Optional

SKILLS_DIR = os.path.join(os.path.dirname(__file__), "skills")
AGENT_DIRS = {"claude": ".claude", "agents": ".agents", "codex": ".agents"}


class InstallError(ValueError):
    pass


def available() -> Dict[str, str]:
    """{skill name: description} for bundled skills."""
    out = {}
    for name in sorted(os.listdir(SKILLS_DIR)):
        path = os.path.join(SKILLS_DIR, name, "SKILL.md")
        if not os.path.isfile(path):
            continue
        desc = ""
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("description:"):
                    desc = line.split(":", 1)[1].strip()
                    break
        out[name] = desc
    return out


def target_dir(agent: str = "claude", scope: str = "user", dest: Optional[str] = None,
               home: Optional[str] = None, project: Optional[str] = None) -> str:
    if dest:
        return os.path.abspath(dest)
    if agent not in AGENT_DIRS:
        raise InstallError(f"unknown agent {agent!r}; use one of {sorted(AGENT_DIRS)} or --dest")
    if scope not in ("user", "project"):
        raise InstallError("scope must be 'user' or 'project'")
    base = (home or os.path.expanduser("~")) if scope == "user" else (project or os.getcwd())
    return os.path.join(os.path.abspath(base), AGENT_DIRS[agent], "skills")


def install(target: str, names: Optional[List[str]] = None, force: bool = False) -> List[str]:
    """Copy the selected skills into ``target``. Returns the installed skill folders."""
    skills = available()
    names = names or list(skills)
    unknown = [n for n in names if n not in skills]
    if unknown:
        raise InstallError(f"unknown skill(s) {unknown}; available: {sorted(skills)}")
    existing = [n for n in names if os.path.lexists(os.path.join(target, n))]
    if existing and not force:
        raise InstallError(f"already installed in {target}: {existing} (use --force to replace)")
    os.makedirs(target, exist_ok=True)
    done = []
    for n in names:
        dst = os.path.join(target, n)
        if os.path.islink(dst):
            os.unlink(dst)          # remove the link only, never the folder it points to
        elif os.path.isdir(dst):
            shutil.rmtree(dst)
        elif os.path.exists(dst):
            os.remove(dst)
        shutil.copytree(os.path.join(SKILLS_DIR, n), dst)
        done.append(dst)
    return done

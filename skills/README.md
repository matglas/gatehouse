# gatehouse skills

This directory holds installable agent skills. `skills/gatehouse/` teaches an
agent to request human-approved elevation through gatehouse when a nono sandbox
denies a capability. The agent may file and read requests; it never approves
them.

## Install for OpenCode

From the gatehouse repository root, copy or symlink the skill folder into your
OpenCode skills directory:

```sh
mkdir -p ~/.config/opencode/skills

# copy
cp -R skills/gatehouse ~/.config/opencode/skills/gatehouse

# or symlink, so edits in this repo are picked up immediately
ln -s "$(pwd)/skills/gatehouse" ~/.config/opencode/skills/gatehouse
```

Restart OpenCode (or start a new session) so it discovers the skill. Verify:

```sh
ls -l ~/.config/opencode/skills/gatehouse
```

A symlink is convenient while developing the skill. Use a copy if you want the
installed skill to stay fixed at a point in time.

## Other harnesses

Claude Code and other harnesses that read a skills directory can use the same
folder. Copy or symlink `skills/gatehouse` into that harness's skills path, for
example `~/.claude/skills/gatehouse`:

```sh
mkdir -p ~/.claude/skills
ln -s "$(pwd)/skills/gatehouse" ~/.claude/skills/gatehouse
```

Check your harness's documentation for the exact directory and whether it
requires the folder name to match the `name` in the frontmatter.

## Requirements

The skill assumes the `gatehouse` CLI is installed, the `serve` process is
running, and the agent's nono profile grants the socket plus `agent-tokens/`
access. See `docs/INSTALL.md` in this repository.

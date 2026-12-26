import assert from "node:assert/strict"
import { execFileSync, spawnSync } from "node:child_process"
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"
import { date, find, next, places, section } from "./release.mjs"

const root = new URL("..", import.meta.url).pathname

test("the next version", () => {
  assert.equal(next("1.2.3", "patch"), "1.2.4")
  assert.equal(next("1.2.3", "minor"), "1.3.0")
  assert.equal(next("1.2.3", "major"), "2.0.0")
  assert.equal(next("1.2.0-rc.1", "patch"), "1.2.0")
  assert.equal(next("1.2.3", "2.0.0-rc.1"), "2.0.0-rc.1")
  for (const bad of ["1.2", "v1.2.3", "01.2.3", "1.2.3;ls", "nothing"]) assert.throws(() => next("1.2.3", bad))
})

test("the changelog", () => {
  const log = "# Changelog\n\n## Unreleased\n\n- New.\n\n## 1.0.0 (2026-01-01)\n\n- Old.\n"
  const dated = date(log, "1.1.0", "2026-02-01")
  assert.equal(section(dated, "1.1.0"), "- New.")
  assert.equal(section(dated, "1.0.0"), "- Old.")
  assert.equal(section(dated, "1.0"), undefined)
  assert.throws(() => date(dated, "1.2.0", "2026-03-01"), /nothing under/)
  assert.throws(() => date(log, "1.0.0", "2026-03-01"), /already has/)

  const candidate = date(log, "1.1.0-rc.0", "2026-02-01")
  assert.equal(date(candidate, "1.1.0", "2026-02-01"), dated)
  assert.throws(() => date(candidate, "1.2.0", "2026-03-01"), /nothing under/)
  assert.throws(() => date(candidate, "1.1.0-rc.1", "2026-03-01"), /nothing under/)
  assert.throws(() => date("# Changelog\n\n## Unreleased\n", "1.1.0", "2026-03-01"), /nothing under/)
})

test("a release, in a copy of this repository", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "release-"))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [origin, work] = [join(dir, "origin.git"), join(dir, "work")]
  const git = (...args) => execFileSync("git", args, { cwd: work, encoding: "utf8", stdio: "pipe" }).trim()
  const run = (...args) => spawnSync("node", ["scripts/release.mjs", ...args], { cwd: work, encoding: "utf8" })
  execFileSync("git", ["init", "--quiet", "--bare", "--initial-branch=main", origin])
  execFileSync("git", ["init", "--quiet", "--initial-branch=main", work])
  for (const file of new Set(["CHANGELOG.md", "scripts/release.mjs", ...places.map(([f]) => f)])) cpSync(join(root, file), join(work, file))
  const log = join(work, "CHANGELOG.md")
  execFileSync("node", ["-e", `fs.writeFileSync(process.argv[1], "# Changelog\\n\\n## Unreleased\\n\\n- New.\\n")`, log])
  for (const [k, v] of [["user.name", "Test"], ["user.email", "test@example.com"], ["commit.gpgsign", "false"], ["tag.gpgsign", "false"]]) git("config", k, v)
  git("remote", "add", "origin", origin)
  git("add", ".")
  git("commit", "--quiet", "-m", "Start")
  git("push", "--quiet", "origin", "main")

  assert.equal(run("9.8.7", "--dry").status, 0)
  assert.equal(git("status", "--porcelain"), "")

  assert.equal(run("set", "1.2").status, 1)
  assert.equal(run("set", "9.8.7-rc.0").status, 0)
  assert.equal(run("check").stdout, "9.8.7-rc.0\n")
  git("checkout", "--quiet", ".")

  const done = run("9.8.7", "--push")
  assert.equal(done.status, 0, done.stderr)
  assert.equal(run("check", "9.8.7").status, 0)
  assert.equal(run("notes", "9.8.7").stdout, "- New.\n")
  assert.equal(git("log", "-1", "--format=%s"), "Release 9.8.7")
  const pushed = git("ls-remote", origin)
  for (const ref of ["refs/heads/main", "refs/tags/v9.8.7^{}", "refs/tags/packages/go/v9.8.7^{}"])
    assert.ok(pushed.includes(`${git("rev-parse", "HEAD")}\t${ref}`), ref)

  assert.match(run("patch").stderr, /nothing under/)
  git("checkout", "--quiet", "-b", "other")
  execFileSync("node", ["-e", `fs.appendFileSync(process.argv[1], "\\n## Unreleased\\n\\n- More.\\n")`, log])
  assert.match(run("patch").stderr, /commit or stash/)
  git("commit", "--quiet", "-am", "More")
  assert.match(run("patch").stderr, /from main/)
})

test("all versions here agree", () => {
  const versions = places.map(([file, pattern]) => find(file, pattern, readFileSync(join(root, file), "utf8")))
  assert.equal(new Set(versions).size, 1, versions.join(", "))
})

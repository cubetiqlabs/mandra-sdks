#!/usr/bin/env node
/* Makes a release: the version in every SDK, the changelog, one commit and its
   tags. Pushing them starts .github/workflows/release.yml, which publishes.

     node scripts/release.mjs patch | minor | major | 1.2.3 | 1.2.3-rc.1
       --dry    show what would change, and change nothing
       --push   push the commit and the tags too

     node scripts/release.mjs check [1.2.3]   do all versions agree?
     node scripts/release.mjs set 1.2.3       only write the version into the files
     node scripts/release.mjs notes 1.2.3     this version's part of the changelog */
import { execFileSync } from "node:child_process"
import { readFileSync, writeFileSync } from "node:fs"
import { pathToFileURL } from "node:url"

const VERSION = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$/

/* Every place that has the version. Each pattern keeps what is around it in its
   first group, and must match exactly once. */
export const places = [
  ["packages/go/http.go", /(const Version = ")([^"]+)/g],
  ["packages/node/package.json", /(\n  "version": ")([^"]+)/g],
  ["packages/node/package-lock.json", /(^\{\n  "name": "@cubis\/mandra",\n  "version": ")([^"]+)/g],
  ["packages/node/package-lock.json", /(\n    "": \{\n      "name": "@cubis\/mandra",\n      "version": ")([^"]+)/g],
  ["packages/node/src/http.ts", /(export const VERSION = ")([^"]+)/g],
  ["packages/rust/Cargo.toml", /(\[package\]\nname = "mandra"\nversion = ")([^"]+)/g],
  ["packages/rust/Cargo.lock", /(\nname = "mandra"\nversion = ")([^"]+)/g],
]

export function find(file, pattern, text) {
  const found = [...text.matchAll(pattern)]
  if (found.length !== 1) throw new Error(`${file}: expected one version, found ${found.length}`)
  return found[0][2]
}

export function next(current, how) {
  if (VERSION.test(how)) return how
  const [major, minor, patch] = current.split("-")[0].split(".").map(Number)
  // 1.2.0-rc.1 leads to 1.2.0, not to 1.2.1.
  if (how === "patch") return `${major}.${minor}.${current.includes("-") ? patch : patch + 1}`
  if (how === "minor") return `${major}.${minor + 1}.0`
  if (how === "major") return `${major + 1}.0.0`
  throw new Error(`say patch, minor, major or a version such as 1.2.3, not "${how}"`)
}

/** What is under a heading of the changelog, or undefined without one. */
export function section(changelog, title) {
  const lines = changelog.split("\n")
  const from = lines.findIndex((l) => l === `## ${title}` || l.startsWith(`## ${title} `))
  if (from < 0) return undefined
  const rest = lines.slice(from + 1)
  const to = rest.findIndex((l) => l.startsWith("## "))
  return rest.slice(0, to < 0 ? undefined : to).join("\n").trim()
}

/** Turns "Unreleased" into the version. With nothing new since 1.2.0-rc.1, its
    notes become those of 1.2.0. */
export function date(changelog, version, day) {
  if (section(changelog, version) !== undefined) throw new Error(`CHANGELOG.md already has ${version}`)
  const latest = changelog.match(/^## .*$/m)?.[0] ?? ""
  const from = section(changelog, "Unreleased") ? "## Unreleased" : latest
  if (from !== "## Unreleased" && !from.startsWith(`## ${version}-`))
    throw new Error('CHANGELOG.md has nothing under "## Unreleased": say there what changed')
  return changelog.replace(`\n${from}\n`, `\n## ${version} (${day})\n`)
}

const read = (file) => readFileSync(file, "utf8")
const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim()

function check(want) {
  const all = places.map(([file, pattern]) => [file, find(file, pattern, read(file))])
  const version = want ?? all[0][1]
  const wrong = all.filter(([, v]) => v !== version)
  if (wrong.length) throw new Error(`not ${version}: ${wrong.map(([f, v]) => `${f} (${v})`).join(", ")}`)
  return version
}

function set(version) {
  if (!VERSION.test(version)) throw new Error(`"${version}" is not a version such as 1.2.3`)
  for (const [file, pattern] of places) writeFileSync(file, read(file).replace(pattern, `$1${version}`))
  check(version)
}

function release(how, { dry, push }) {
  const current = check()
  const version = next(current, how)
  const tags = [`v${version}`, `packages/go/v${version}`] // Go finds a module in a folder by the second
  const changelog = date(read("CHANGELOG.md"), version, new Date().toISOString().slice(0, 10))

  if (!dry) {
    if (git("status", "--porcelain")) throw new Error("commit or stash your changes first")
    if (git("branch", "--show-current") !== "main") throw new Error("release from main")
    git("fetch", "--quiet", "--tags", "origin", "main")
    if (git("rev-parse", "HEAD") !== git("rev-parse", "FETCH_HEAD")) throw new Error("main is not the same as on GitHub: pull or push first")
  }
  if (git("tag", "--list", ...tags)) throw new Error(`${version} has been released already`)

  console.log(`${current} -> ${version}\n\n${section(changelog, version)}\n`)
  if (dry) return console.log("Nothing was changed.")

  set(version)
  writeFileSync("CHANGELOG.md", changelog)
  git("commit", "--quiet", "--message", `Release ${version}`, "--", "CHANGELOG.md", ...new Set(places.map(([file]) => file)))
  for (const tag of tags) git("tag", "--annotate", tag, "--message", `Mandra SDKs ${version}`)

  const refs = ["push", "--atomic", "origin", "main", ...tags]
  if (push) {
    git(...refs)
    console.log("Pushed. GitHub publishes it now: https://github.com/cubetiqlabs/mandra-sdks/actions")
  } else {
    console.log(`Look at it with "git show", then publish it:\n\n  git ${refs.join(" ")}\n`)
    console.log(`Or take it back:\n\n  git tag --delete ${tags.join(" ")} && git reset --hard HEAD~1`)
  }
}

function main(args) {
  const flags = args.filter((a) => a.startsWith("--"))
  const [command, value] = args.filter((a) => !a.startsWith("--"))
  const unknown = flags.find((f) => f !== "--dry" && f !== "--push")
  if (unknown) throw new Error(`there is no ${unknown}`)
  if (!command) throw new Error("say patch, minor, major or a version such as 1.2.3")
  if (command === "check") return console.log(check(value))
  if (command === "set") return set(value ?? "")
  if (command === "notes") {
    const notes = section(read("CHANGELOG.md"), value)
    if (!notes) throw new Error(`CHANGELOG.md has no notes for ${value}`)
    return console.log(notes)
  }
  release(command, { dry: flags.includes("--dry"), push: flags.includes("--push") })
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  process.chdir(new URL("..", import.meta.url).pathname)
  try {
    main(process.argv.slice(2))
  } catch (error) {
    console.error(error.message)
    process.exit(1)
  }
}

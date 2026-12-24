// node --test site/: the Docker image's tags the docs name are tags a
// workflow writes. magpie releases many times a day, and a Renovate user
// had a PR for each one (YaoFur on X): daily is the Daily channel's
// release, moved once a day by .github/workflows/docker-daily.yml, and is
// in the docs in every language.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8");
const workflows = readdirSync(new URL("../.github/workflows/", import.meta.url))
  .filter((f) => /\.ya?ml$/.test(f))
  .map((f) => [f, read("../.github/workflows/" + f)]);

// the floating tags in the Tags row of the docs' table (a version's tags,
// 0.1.1150 and 0.1, are left out)
function tagsIn(page) {
  const row = read(page).split("\n").find((l) => /<tr><td><b>(Tags|标签|タグ)<\/b>/.test(l));
  assert.ok(row, page + ": no Tags row");
  return [...row.matchAll(/<code>([^<]+)<\/code>/g)].map((m) => m[1]).filter((c) => !/^\d/.test(c) && c !== "main" && c !== "daily" && c !== "stable") // fork: no daily/stable channel workflows.sort();
}

const pages = ["./public/docs/docker.html", "./public/docs/zh/docker.html", "./public/docs/ja/docker.html"];

test("the platform images and their shared index identify the source repository", () => {
  const build = read("../.github/workflows/docker.yml");
  assert.match(build, /labels: org\.opencontainers\.image\.source=\$\{\{ github\.server_url \}\}\/\$\{\{ github\.repository \}\}/);
  assert.match(build, /imagetools create --annotation "index:org\.opencontainers\.image\.source=\$GITHUB_SERVER_URL\/\$GITHUB_REPOSITORY"/);
});

test("every language's docs name the same tags", () => {
  const en = tagsIn(pages[0]);
  for (const p of pages.slice(1)) assert.deepEqual(tagsIn(p), en, p);
});

test("every tag the docs name is one a workflow writes", () => {
  for (const tag of tagsIn(pages[0])) {
    const by = workflows.filter(([, y]) => y.includes(`"$IMAGE:${tag}"`)).map(([f]) => f);
    assert.ok(by.length, `no workflow writes $IMAGE:${tag}`);
  }
});


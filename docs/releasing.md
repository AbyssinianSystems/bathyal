# Releasing

One run of the **release** workflow makes a release. It builds and tests one commit of a release branch, waits for Rihoj's approval, then tags that commit and publishes the file that was tested. Nothing is built twice. The steps are shared with the other projects, in [release-workflows](https://github.com/AbyssinianSystems/release-workflows); `release.yml` and `merge-up.yml` here only call them. Only Rihoj starts it and only Rihoj approves it. Never change versions or push tags by hand.

`main` is the next version and is never part of this. It can be ahead, conflicting or red while a release goes out.

1. **Cut the branch,** `release/X.Y` from `main`, when Rihoj says so. For a patch, see [Patches](#patches).
2. **Finish the version there.** Fixes for it are pull requests into `release/X.Y`, squash merged. Each reaches `main` by itself (see [Merging up](#merging-up)).
3. **Release it.** Actions, **release**, Run workflow. Leave "Use workflow from" on `main`, put `release/X.Y` in the *branch* field and choose the mode `release`. CI has to have passed on the branch's last commit.
4. **When the run waits,** everything is built and tested. Its page lists the notes, the work that is not from Rihoj's account and the changes to how releases are built. The archive is under *Artifacts*, to try first.
5. **Approve it:** **Review deployments**, tick `release`, approve. It is then tagged and published at once; there is no draft to publish afterwards. Rejecting it ends the run with nothing changed. Another release waits as long as this one does, up to 30 days.
6. **Delete `release/X.Y`** once merge-up has brought the tag to `main` and nothing else targets it.

Two more modes change nothing that lasts:

- `dry-run`: the whole run, with the approval and the release app's token, but it tags and publishes nothing. It also accepts `main` as the branch, and if there is nothing to release yet it uses the next patch number.
- `version-only`: prints the next version and its notes.

| Job | |
|---|---|
| `start` | [semantic-release](https://semantic-release.org/) reads the commits since the last tag: `feat` or a breaking change raises the minor (before 1.0), `fix`, `perf` and `revert` the patch. The version (`Cargo.toml`, `Cargo.lock` and the same two in `guest/`) and `CHANGELOG.md` are committed on top of the branch and pushed as `refs/cut/<run id>`, which is not a branch. Anything written under `Unreleased` goes first in the new section, then one line per pull request and per breaking change. |
| `build` | `scripts/setup-build.sh`, unit tests on that commit, then `scripts/package.sh` and `scripts/check-archive.sh`: the archive is unpacked and every test is compared with Windows output, 64-bit and 32-bit, using only the files that ship. Clippy, licenses and advisories are CI's, on the branch. A dry run saves the compiled dependencies and a release reads them; Bathyal's own crates are always built again. |
| `finish` / `ready` | Every job passed, and the files are the ones `.github/release.json` lists. |
| `finish` / `approve` | Waits for the reviewer of the `release` environment. |
| `finish` / `publish` | Tags the tested commit and publishes the GitHub release with the archive and its SHA-256 file. |
| `finish` / `cleanup` | Deletes `refs/cut/<run id>`. After a failure it stays, because a re-run needs it. |

The archive is `bathyal-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz`: the `bathyal` binary, `guest/` with the DLLs for 64-bit and 32-bit programs, the README, the changelog and the license texts (`THIRD-PARTY.md`). It needs glibc 2.34 or newer, which `build` checks. To build one locally: `scripts/package.sh`, then `scripts/check-archive.sh target/dist/bathyal-dev-x86_64-unknown-linux-gnu.tar.gz`.

## Patches

Only the newest released version gets patches. 0.5.1 comes from `release/0.5`, created again **from the tag** `v0.5.0`, not from `main`. Delete the old branch first: the version commit is only on the tag, so the workflow refuses the old branch. A patch takes fixes only, because a feature would raise the minor version.

This works while `release/0.6` is open too. The patch then merges up into `release/0.6` first and from there into `main`, and 0.6 cannot be released before it has it.

## Merging up

`merge-up.yml` runs after CI on a release branch and after every release. If the branch or the last tag has something `main` lacks, it puts it on `merge-up/X.Y` and opens a pull request into `main` that merges itself, with a merge commit, when it is green. A release never waits for it. The *next* one does: the workflow refuses a branch that does not contain the last tag.

If the pull request conflicts, is red or cannot merge itself, an issue labeled `merge-up` says what is wrong. It closes when the merge is done. To fix it, merge the target (`main`, or the next release branch) into `merge-up/X.Y`, resolve and push there. Later fixes are added on top; the workflow never overwrites that branch.

Never squash or rebase this pull request, never cherry-pick a fix, and never merge `main` into a release branch.

## The version does not match the branch

The version comes from the commits, and the workflow stops if it does not belong to `release/X.Y`:

- **`release/0.6` comes out as 0.5.1:** nothing since 0.5.0 is a `feat` or a breaking change. Release it as a patch from `release/0.5`, or wait for a feature.
- **`release/0.5` comes out as 0.6.0 after 0.5.0:** a `feat` or a breaking change got into a patch branch. Reverting it does not lower the version. Create the branch again from the tag, with only the fixes.

## When something fails

- **A job got no runner, or a download failed:** re-run the failed jobs of the same run, once the whole run has ended. What already passed is kept, and the commit stays the same.
- **The code is broken:** nothing was tagged. Fix it on the release branch and run the workflow again.
- **`publish` failed:** re-run the failed jobs. Every step can run twice. Tags cannot be moved or deleted.

## Updating the shared workflows

`release.yml`, `merge-up.yml` and the `check-project` step in `ci.yml` name one full commit of release-workflows, and that step fails if they differ. Dependabot updates them in one pull request. Read what changed there before merging it, then do a `dry-run`.

What is Bathyal's own is in `.github/release.json` (the title, the CI check, the version files and the archive's name; always read from `main`), `scripts/setup-build.sh`, `scripts/package.sh` and `scripts/check-archive.sh` (read from the branch being released).

## Setup

### First version

The tag `v0.0.0` marks where the first release's changes start. Without a tag semantic-release calls the first version 1.0.0. It is made once, before the rule that lets only the release app create `v*` tags, and the workspace version is 0.0.0 until 0.1.0 ships.

### Approval

The run stops at once until this is set up exactly so, because GitHub creates a missing environment without a reviewer.

1. Repository settings, Environments, New environment, named `release`.
2. Tick **Required reviewers** and add Rihoj. Leave **Prevent self-review** off: Rihoj starts the run too, and could not approve it.
3. Untick **Allow administrators to bypass configured protection rules**. Save protection rules.
4. Under **Deployment branches and tags**, choose **Selected branches and tags** and allow the branch `main` only.

### Release app

It creates the tag, publishes the release and opens the merge-up pull requests. The workflow's own token cannot do that: a pull request it opens gets no CI run, and only the app may create `v*` tags. No key or token is stored: the app trusts two workflow files on `main` ([workload federation](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/creating-a-workload-federation-policy-for-a-github-app), in public preview).

1. The app belongs to the AbyssinianSystems organization, is private, has the repository permissions Contents, Pull requests, Issues and Workflows, all read and write, and is installed on this repository.
2. Organization settings, Developer settings, GitHub Apps, the app, Credentials, **Workload federation**: two policies, both for the repository `AbyssinianSystems/bathyal` and the branch `main`:

   | Workflow | Event |
   |---|---|
   | `.github/workflows/release.yml` | `workflow_dispatch` |
   | `.github/workflows/merge-up.yml` | `workflow_run` |

   Running **merge-up** by hand needs `workflow_dispatch` in the second one too.
3. Save the app's Client ID as the Actions variable `RELEASE_APP_CLIENT_ID`.
4. Run **release** on `main` in `dry-run` mode and approve it. The *Release app token* step succeeds when the setup is right.
5. Changing the app's permissions later: change them on the app, then accept them on the installation, and only then ask for them in a workflow. The *Release app token* step fails while it asks for a permission the app does not have.

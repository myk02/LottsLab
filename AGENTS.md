# Repository workflow

- This user has asked for requested Lotts Labs changes to be published to GitHub. Commit finished, relevantly checked changes to `main` and confirm the resulting GitHub checks. Preserve unrelated workspace edits.
- If branch protection requires a pull request, open one, wait for its required checks, and merge it after they pass.
- Publish a Windows installer only for a versioned release: update the package version, create the matching `v<version>` tag, then confirm the release contains the installer asset.
- Never say a change or installer is published until the GitHub commit or release asset is visible.


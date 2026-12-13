# Repository instructions

## Technical writing

Use ASD-STE100 Simplified Technical English for project documentation, code
comments, docstrings, and technical explanations about this project.

- For general words, use the meanings and parts of speech that the STE
  dictionary approves. Use the same technical term each time you refer to the
  same thing.
- Write complete sentences without contractions. Use active voice for
  instructions and prefer it for descriptions.
- Use the command form of the verb in instructions. Give one instruction per
  sentence unless the actions occur at the same time. Use 20 words or fewer.
- Give each descriptive sentence one topic. Use 25 words or fewer.
- Keep commands, options, file names, and code identifiers as written.

For the full rules and dictionary, see the [ASD-STE100 specification][ste].

## Mutation engine

Update [INSTRUCTION_REPLACEMENTS.md](INSTRUCTION_REPLACEMENTS.md) when supported
modes, replacement rules, operand restrictions, or required options change.

## Publishing

GitHub Actions starts the [Release workflow][release] when you push a tag in
the form `vX.Y.Z`. The workflow checks the tag against the version in
`pyproject.toml`. It builds and checks the source distribution and wheel.
It attaches both files to the GitHub release. Then it uploads the same files
to PyPI with Trusted Publishing.

1. Set the release version in `pyproject.toml`.
2. Commit the version change. Make sure that the release commit includes the
   workflow file.
3. Create an annotated tag on the release commit.
4. Push the release commit and tag to GitHub.

These commands use `0.4.2` as the release version and `master` as the branch.

```sh
git tag -a v0.4.2 -m "Release 0.4.2"
git push --atomic origin master v0.4.2
```

Check that the Release workflow succeeds. Make sure that the GitHub release
has both files. Make sure that [PyPI][pypi] shows the release version.

If a publication job fails, check its log. Correct the cause of the failure.
Select **Re-run failed jobs** to use the files from the completed build.

### PyPI Trusted Publisher

The Trusted Publisher for `metame` uses these settings.

| Field | Value |
| --- | --- |
| Owner | `a0rtega` |
| Repository | `metame` |
| Workflow filename | `release.yml` |
| Environment | `pypi` |

### Local package checks

Use a clean checkout with an empty `dist/` directory. Activate the virtual
environment. Build and check the source distribution and wheel.

```sh
python -m pip install build twine
python -m build
python -m twine check --strict dist/*
```

[ste]: https://www.asd-ste100.org/assets/files/ASD-STE100_ISSUE9.pdf
[release]: .github/workflows/release.yml
[pypi]: https://pypi.org/project/metame/

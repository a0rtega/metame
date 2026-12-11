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

## Publishing

Set the release version in `pyproject.toml`. Start from a clean checkout so
`dist/` contains only the release you intend to upload. With the virtual
environment active, build and check the source distribution and wheel.

```sh
python -m pip install build twine
python -m build
python -m twine check --strict dist/*
```

Upload the checked artifacts to PyPI with `python -m twine upload dist/*`.
See the [Python Packaging User Guide][2] for the release workflow.

[ste]: https://www.asd-ste100.org/assets/files/ASD-STE100_ISSUE9.pdf
[2]: https://packaging.python.org/en/latest/guides/section-build-and-publish/

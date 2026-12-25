# Project notes

freecode reads this file before every change. Add anything it should always remember about this project.

## Notes

- `third_party/ui` is a git submodule (remote: `https://github.com/apeiroha/ui.git`); initialize with `git submodule update --init` from the repo root.
- Build outputs go to `heliumsocks/build/` and are ignored by the repo-root `.gitignore` (`build/`, `*.o`).

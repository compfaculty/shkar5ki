# First push to GitHub

Target repository: [github.com/compfaculty/shkar5ki](https://github.com/compfaculty/shkar5ki)

## Prerequisites

1. Create an **empty** public repository on GitHub named `shkar5ki` under the `compfaculty` account (do not add a README or license on GitHub — avoids merge conflicts).
2. From the project root, confirm tests pass:

   ```bash
   cargo test
   make check
   cargo build --release
   ```

## Initial commit and push

```bash
cd /path/to/shkar5ki
git add .gitignore Cargo.toml Cargo.lock Makefile README.md docs/ src/ tests/
git commit -m "Initial public release of shkar5ki SOCKS5 proxy"
git remote add origin https://github.com/compfaculty/shkar5ki.git
git push -u origin master
```

If your default branch is `main`, rename before push or use `git push -u origin main` instead.

## After push

On the GitHub repository page:

- **Description:** Lightweight async SOCKS5 proxy — Rust MicroSocks rewrite
- **Topics:** `socks5`, `rust`, `tokio`, `proxy`

# Security policy

Bathyal does not isolate the programs it runs yet. Before M9 a guest program has the Linux user's full rights; see [docs/security.md](docs/security.md). Reports that a guest can escape a boundary Bathyal does not claim (for example, reading host memory) are expected behavior until then.

## Reporting

Report vulnerabilities privately through GitHub: the repository's **Security** tab, **Report a vulnerability**. Do not open a public issue.

In scope:

- A malformed PE file or guest argument that corrupts Bathyal's state in a way a well-behaved program could trigger by mistake
- Anything in the build, CI or release path that could ship code the maintainers did not write
- After M9: any way out of the sandbox

## Supported versions

Only the newest released version gets fixes. Once a new version is out, older ones get none. Until the first release, only `main` is supported.

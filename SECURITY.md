# Security policy

Public patches are welcome. For vulnerabilities, use a private [GitHub security advisory](https://github.com/kinetixia/tungral/security/advisories/new) when available, or report issues affecting the current `main` branch privately to [kinetixia@proton.me](mailto:kinetixia@proton.me) with the subject **Tungral security**. Include the commit ID, kernel, dependency versions, profile, expected behavior and a minimal example using synthetic data. Remove keys, subscriber information, device identifiers, memory dumps and network addresses from attachments.

Coordinate disclosure timing with the maintainer. Check the behavior on both affected and fixed versions, then document impact and upgrade instructions in the changelog. There is no stable release branch yet.

The [threat model](docs/threat-model.md) identifies trusted components, limitations and configuration risks. If trust may be compromised, preserve the logs and compare measurements against an approved baseline from independent recovery media. Keep sensitive data out of administrative reason strings.

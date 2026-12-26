# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [0.1.5](https://github.com/rvben/husker-fleet/compare/v0.1.4...v0.1.5) - 2026-12-26

### Fixed

- **controller**: repeat an image check that ran out of time ([c3f679d](https://github.com/rvben/husker-fleet/commit/c3f679de5b0f41a35ce8e1ccbb06de572a3b1258))

## [0.1.4](https://github.com/rvben/husker-fleet/compare/v0.1.3...v0.1.4) - 2026-12-26

### Fixed

- **github**: report a runner whose release GitHub refuses ([c9bbdbf](https://github.com/rvben/husker-fleet/commit/c9bbdbfa4a191e1c10de3f3c05d23f948c30d8bf))
- **discovery**: reread a GitHub list that disagrees with its own count ([41d1ced](https://github.com/rvben/husker-fleet/commit/41d1ced9b47554433ad52d896013ce07cdfca52a))
- **discovery**: report why reading a repository failed ([18529a9](https://github.com/rvben/husker-fleet/commit/18529a910f8e3584b85fcb5d247319be7ccbb965))
- **discovery**: find queued jobs in pending GitHub runs ([b5cc7ee](https://github.com/rvben/husker-fleet/commit/b5cc7ee5c8c67220868ab4cfc63142ff9534671e))

## [0.1.3](https://github.com/rvben/husker-fleet/compare/v0.1.2...v0.1.3) - 2026-12-23

### Added

- **sandbox**: clone approved Git bundles into offline guests ([5235a14](https://github.com/rvben/husker-fleet/commit/5235a14564de19d3aa11873adf1f3dbe74fab279))
- **sandbox**: verify egress on handoff and broker pinned package downloads ([e922e27](https://github.com/rvben/husker-fleet/commit/e922e27013cd5f4debac2afc46dec36902c95823))
- improve warm claims, placement locality and maintenance ([d8a8f9f](https://github.com/rvben/husker-fleet/commit/d8a8f9fb9999235f6484ed7eba7922cd34b145f6))
- publish signed boot bundles and support cache volumes ([f9067f1](https://github.com/rvben/husker-fleet/commit/f9067f115fb312f24954704c41c02a16f880a23f))
- add CI warm pools and per-owner concurrency limits ([2ac550b](https://github.com/rvben/husker-fleet/commit/2ac550b74c07d4748e5b8464294dadd82adf2321))
- add digest-pinned worker image contract and bundle builder ([7804a9a](https://github.com/rvben/husker-fleet/commit/7804a9ad063eef00a5d88e846f1ec68a71f4d4a2))
- surface conditions, audit and host state in UI and TUI ([d9f3034](https://github.com/rvben/husker-fleet/commit/d9f3034b07d8277160788e62796383d7ea5e67d4))
- add placement controls, sandbox preemption, quotas and audit tooling ([a3fdf0b](https://github.com/rvben/husker-fleet/commit/a3fdf0b8834d35b0965e9afcf1fe674024f5883a))
- discover several runner profiles per guest platform ([41e242a](https://github.com/rvben/husker-fleet/commit/41e242a45dd50edf2eb26fdd1b2e797fa9d298c9))

### Fixed

- **sandbox**: finish package writes before transferring file ownership ([9a910e4](https://github.com/rvben/husker-fleet/commit/9a910e4c134219845cefe8453b712d55126c126f))

## [0.1.2](https://github.com/rvben/husker-fleet/compare/v0.1.1...v0.1.2) - 2026-12-12

### Added

- explain scheduling decisions and adapt local fleet capacity ([cbc43bc](https://github.com/rvben/husker-fleet/commit/cbc43bcd78ee3d19a382761e74f13eb8f4b60607))
- report local fleet utilization and simulate memory increases ([00c43aa](https://github.com/rvben/husker-fleet/commit/00c43aa0ffc5fc0f92b1f1115255522e4d221cc9))
- match local sandboxes by capability and explain placement ([bccb3f6](https://github.com/rvben/husker-fleet/commit/bccb3f6a1d7c39459cc66089ec2c924c7ad0eaf0))

## [0.1.1](https://github.com/rvben/husker-fleet/compare/v0.1.0...v0.1.1) - 2026-12-12

### Fixed

- **ui**: polish Mission Control layout, drawer visibility, and mobile UX ([2df2a01](https://github.com/rvben/husker-fleet/commit/2df2a014c7f5a582eb0cf52597881073d9beed27))

## [0.1.0] - 2026-12-12

### Added

- add Mission Control UI, live TUI, warm pools, MCP server, and sandbox DX ([c2dbcfc](https://github.com/rvben/husker-fleet/commit/c2dbcfc51167623b67ff116f396a0106f156fda3))
- rename the scheduler and CLI to Husker Fleet ([6c9ee94](https://github.com/rvben/husker-fleet/commit/6c9ee94734bc80ef9a0f1fa8716180a49ba65e71))
- schedule disposable jobs, sandboxes and CI runners on Husker ([f23b8d4](https://github.com/rvben/husker-fleet/commit/f23b8d4117fcc9957dbff40750cb6a3a76ad594a))

### Fixed

- allow a host-specific Linux guest boot timeout ([43c5c0d](https://github.com/rvben/husker-fleet/commit/43c5c0dbc3bd19566eb0838ab60b7e370583e5a2))

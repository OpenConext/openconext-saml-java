# Changelog

High-level overview of the notable changes per release, based on the git history and tags.

## [3.2.2] - 2026-12-05

### Changed
- Internal refactoring of the signature algorithm validation.
- Upgraded Logback, Tomcat Embed and test dependencies (Spring Boot 4.2, Spring Web 7.1, jsoup).

## [3.2.1] - 2026-12-04

### Security
- Enveloped XML signatures using SHA-1, either as signature algorithm or as digest algorithm, are now rejected.
  Only RSA and ECDSA with SHA-256/384/512, and SHA-256/384/512 digests, are accepted.

## [3.2.0] - 2026-12-03

### Added
- `SAMLService.parseAuthnRequestRedirectBinding` to parse an `AuthnRequest` received with the HTTP-Redirect binding,
  including verification of the detached signature. SHA-1 algorithms and duplicate SAML parameters are rejected.
- Support for multiple signing certificates per service provider, e.g. during a key rollover.
  `SAMLServiceProvider` has a new `credentials` list; `getCredential` and `setCredential` still work.

### Changed
- `KeyDescriptor` elements without a `use` attribute in SP metadata are now also used for signature validation.
- Clearer errors for an `AuthnRequest` without an issuer or from a service provider without available metadata.

## [3.1.3] - 2026-11-11

### Changed
- Dependency upgrades, including Logback 1.6 and Tomcat Embed 11.0.26.
- Upgraded GitHub Actions and Maven build plugins.

## [3.1.2] - 2026-08-19

### Changed
- Dependency upgrades, including OpenSAML 5.2.3 and Tomcat Embed 11.0.25.
- Tests now run on Spring Boot 4.1 and Spring Web 7.

## [3.1.1] - 2026-04-20

This release is also tagged as `3.0.1`.

### Changed
- **Breaking:** migrated from OpenSAML 4.3 to OpenSAML 5.2.
- **Breaking:** replaced `javax.xml.bind` (JAXB) with `jakarta.xml.bind`.
- Upgraded to Tomcat Embed 11 and WireMock 3, among other dependency upgrades.

### Added
- Dependabot configuration for automated dependency updates.
- License file.

## [3.0.0] - 2025-01-08

### Changed
- **Breaking:** migrated from `javax.servlet.http.HttpServletResponse` to `jakarta.servlet.http.HttpServletResponse`,
  for compatibility with Spring Security 6.
- Upgraded to Tomcat Embed 10.1 and other dependencies to resolve security alerts.

## [2.0.0] - 2024-11-08

First tagged release.

### Added
- SAML library based on OpenSAML, derived from Spring SAML without the Spring dependencies.
- Parsing and validation of `AuthnRequest` messages, and creating and sending SAML responses.
- Service provider functionality, with support for multiple service providers whose metadata is resolved dynamically.
- SAML metadata generation.
- GitHub Actions build with test coverage badges.

### Changed
- Migrated to Java 21.

### Security
- Protection against signature wrapping and node splitting attacks on SAML requests, with tests.

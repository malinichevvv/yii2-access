# Changelog

All notable changes to `malinichevvv/yii2-access` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-05-18

First public release.

### Added

- **Access checks** — `checkAccess()`, `checkMultipleAccess()`, `hasPermission()`,
  `hasRole()` on the `AccessManager` component.
- **Hierarchical role inheritance** — recursive CTE for MySQL 8+ / PostgreSQL,
  with an automatic iterative fallback for older MySQL; cycle detection via
  `canInherit()`.
- **Permission groups** — organise permissions by module for clean admin UI trees.
- **Dynamic rules** — attach a callable to any permission for contextual,
  parameter-aware access decisions.
- **Two-layer caching** — per-request in-memory pool plus a configurable
  persistent cache (Redis, etc.) with tag-based invalidation.
- **PHP 8 attributes** — `#[RequirePermission]` and `#[RequireRole]` for
  declarative controller guards, enforced by `AccessControlBehavior`.
- **Behaviors** — `AccessControlBehavior` (controller) and `UserAccessBehavior`
  (User model).
- **Config-based filter** — `PermissionFilter` for rule declarations in
  `behaviors()`.
- **Static facade** — `Am` for concise one-liner checks anywhere in the codebase.
- **Events** — before/after hooks for access checks and every role/permission
  mutation, with cancellable `before*` events.
- **Optional audit log** — append-only `access_audit_log` table recording every
  access-changing operation (actor, IP, user-agent).
- **Multi-tenant mode** — optional `company_id` scoping of roles per tenant.
- **ActiveRecord models** for all tables, ready for use in admin UIs.
- **Console controller** — `access/*` commands for cache flushing and
  role/permission inspection.
- **Migrations** — core tables and audit log as two independent migrations.
- **i18n** — English, Russian and Ukrainian message translations.

### Security

- `AccessManager::checkAccess()` now caches only the static (role/permission)
  decision in the per-request pool and re-evaluates dynamic rules on every call.
  A denied static check can no longer be overridden by a dynamic rule — previously
  a call carrying dynamic params after a cached denial could incorrectly return
  `true`.
- `AccessControlBehavior` now resolves hyphenated action IDs to their inline
  method names (`user-list` → `actionUserList`), matching Yii's own convention.
  Previously, method-level `#[RequirePermission]` / `#[RequireRole]` attributes
  on such actions were silently skipped, leaving the action unguarded.
- `AccessManager::checkMultipleAccess()` now evaluates dynamic rules for granted
  permissions, keeping its result consistent with `checkAccess()`.

[1.0.0]: https://github.com/malinichevvv/yii2-access/releases/tag/1.0.0
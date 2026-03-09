<?php

namespace malinichevvv\access\attributes;

/**
 * Declarative role guard for controller actions.
 *
 * When multiple roles are supplied, the user must hold **at least one** of them
 * (OR semantics). Stack multiple `#[RequireRole]` attributes for AND semantics.
 *
 * ## Example
 *
 * ```php
 * use malinichevvv\access\attributes\RequireRole;
 * use malinichevvv\access\behaviors\AccessControlBehavior;
 *
 * class AdminController extends Controller
 * {
 *     public function behaviors(): array
 *     {
 *         return ['access' => AccessControlBehavior::class];
 *     }
 *
 *     // Only admins can access the whole controller
 *     #[RequireRole('admin')]
 *     public function actionIndex(): string { ... }
 *
 *     // Either admin or super-admin
 *     #[RequireRole(['admin', 'super_admin'])]
 *     public function actionSettings(): string { ... }
 * }
 * ```
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD | \Attribute::IS_REPEATABLE)]
final class RequireRole
{
    /** @var string[] */
    public readonly array $roles;

    /**
     * @param string|string[] $roles   Role code or array of codes (OR semantics within one attribute).
     * @param string|null     $message Custom error message. Falls back to the i18n default.
     */
    public function __construct(
        string|array $roles,
        public readonly ?string $message = null,
    ) {
        $this->roles = (array) $roles;
    }
}

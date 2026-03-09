<?php

namespace malinichevvv\access\attributes;

/**
 * Declarative permission guard for controller actions.
 *
 * Apply to a controller class or individual action method.
 * When applied to a class, the permission is required for **all** actions.
 * When applied to a method, it only guards that action.
 *
 * Multiple attributes may be stacked — the user must hold **all** listed permissions.
 *
 * ## Example
 *
 * ```php
 * use malinichevvv\access\attributes\RequirePermission;
 * use malinichevvv\access\behaviors\AccessControlBehavior;
 *
 * class OrderController extends Controller
 * {
 *     public function behaviors(): array
 *     {
 *         return [
 *             'access' => AccessControlBehavior::class,
 *         ];
 *     }
 *
 *     #[RequirePermission('order.create')]
 *     public function actionCreate(): string { ... }
 *
 *     #[RequirePermission('order.view')]
 *     #[RequirePermission('report.view')]
 *     public function actionReport(): string { ... }
 * }
 * ```
 */
#[\Attribute(\Attribute::TARGET_CLASS | \Attribute::TARGET_METHOD | \Attribute::IS_REPEATABLE)]
final class RequirePermission
{
    /**
     * @param string      $permission  Permission code to enforce (e.g. `'order.create'`).
     * @param string|null $message     Custom error message. Falls back to the i18n default.
     */
    public function __construct(
        public readonly string $permission,
        public readonly ?string $message = null,
    ) {}
}

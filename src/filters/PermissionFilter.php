<?php

namespace malinichevvv\access\filters;

use Yii;
use yii\base\Action;
use yii\base\ActionFilter;
use yii\web\ForbiddenHttpException;
use malinichevvv\access\AccessManager;

/**
 * PermissionFilter — a declarative action filter for config-based access control.
 *
 * Use this when you prefer to declare rules in `behaviors()` rather than
 * via PHP attributes. Rules follow the same format as Yii2's built-in
 * {@see \yii\filters\AccessControl} but leverage the AccessManager component.
 *
 * ## Configuration
 *
 * ```php
 * public function behaviors(): array
 * {
 *     return [
 *         'permission' => [
 *             'class' => \malinichevvv\access\filters\PermissionFilter::class,
 *             'rules' => [
 *                 // Allow everyone to view
 *                 ['allow' => true, 'actions' => ['index', 'view'], 'permissions' => []],
 *
 *                 // Require a permission
 *                 ['allow' => true, 'actions' => ['create'], 'permissions' => ['order.create']],
 *
 *                 // Require a role
 *                 ['allow' => true, 'actions' => ['delete'], 'roles' => ['admin']],
 *
 *                 // Require both a role AND a permission
 *                 ['allow' => true, 'actions' => ['settings'], 'roles' => ['admin'], 'permissions' => ['settings.update']],
 *
 *                 // Deny everything else
 *                 ['allow' => false],
 *             ],
 *         ],
 *     ];
 * }
 * ```
 *
 * ### Rule structure
 *
 * | Key           | Type            | Description                                                              |
 * |---------------|-----------------|--------------------------------------------------------------------------|
 * | `allow`       | bool            | **Required.** `true` = grant, `false` = deny.                           |
 * | `actions`     | string[]        | Action IDs this rule applies to. Omit / empty = applies to all actions.  |
 * | `permissions` | string[]        | All listed permissions must be held by the user.                         |
 * | `roles`       | string[]        | At least one of the listed role codes must be held by the user.          |
 * | `matchCallback` | callable      | `fn(Rule $rule, Action $action): bool` — custom match logic.             |
 * | `denyCallback`  | callable      | `fn(Rule $rule, Action $action): void` — custom deny handler.            |
 */
class PermissionFilter extends ActionFilter
{
    /**
     * ID of the AccessManager application component.
     */
    public string $component = 'access';

    /**
     * Access rules.
     * Each element is an array with keys described in the class docblock.
     *
     * @var array<int, array>
     */
    public array $rules = [];

    /**
     * Default deny callback. Called when a rule denies access and the rule
     * itself has no `denyCallback`. Receives `(array $rule, Action $action)`.
     *
     * @var callable|null
     */
    public $denyCallback = null;

    public function beforeAction($action): bool
    {
        /** @var AccessManager $am */
        $am = Yii::$app->get($this->component);

        $userId = Yii::$app->user->isGuest ? null : (int) Yii::$app->user->id;

        foreach ($this->rules as $rule) {
            if (!$this->matchesAction($rule, $action)) {
                continue;
            }

            if (isset($rule['matchCallback']) && !($rule['matchCallback'])($rule, $action)) {
                continue;
            }

            $allow = (bool) ($rule['allow'] ?? false);

            if (!$allow) {
                $this->denyAccess($rule, $action);
                return false;
            }

            // Guest check
            if ($userId === null) {
                $this->denyAccess($rule, $action);
                return false;
            }

            // Permission checks (all must pass)
            $requiredPermissions = (array) ($rule['permissions'] ?? []);
            foreach ($requiredPermissions as $permission) {
                if (!$am->checkAccess($userId, $permission)) {
                    $this->denyAccess($rule, $action);
                    return false;
                }
            }

            // Role checks (at least one must match)
            $requiredRoles = (array) ($rule['roles'] ?? []);
            if (!empty($requiredRoles) && !$am->hasRole($userId, $requiredRoles)) {
                $this->denyAccess($rule, $action);
                return false;
            }

            // Rule matched and all checks passed
            return true;
        }

        // No matching rule → deny by default
        throw new ForbiddenHttpException(Yii::t('access', 'Access denied.'));
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private function matchesAction(array $rule, Action $action): bool
    {
        if (empty($rule['actions'])) {
            return true;
        }
        return in_array($action->id, (array) $rule['actions'], true);
    }

    /**
     * @throws ForbiddenHttpException
     */
    private function denyAccess(array $rule, Action $action): void
    {
        if (isset($rule['denyCallback'])) {
            ($rule['denyCallback'])($rule, $action);
            return;
        }

        if ($this->denyCallback !== null) {
            ($this->denyCallback)($rule, $action);
            return;
        }

        throw new ForbiddenHttpException(Yii::t('access', 'Access denied.'));
    }
}

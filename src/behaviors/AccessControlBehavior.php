<?php

namespace malinichevvv\access\behaviors;

use ReflectionClass;
use ReflectionMethod;
use Yii;
use yii\base\Action;
use yii\base\ActionEvent;
use yii\base\Behavior;
use yii\web\Controller;
use yii\web\ForbiddenHttpException;
use malinichevvv\access\AccessManager;
use malinichevvv\access\attributes\RequirePermission;
use malinichevvv\access\attributes\RequireRole;

/**
 * AccessControlBehavior — controller behavior that enforces access control
 * declared via PHP 8 attributes ({@see RequirePermission}, {@see RequireRole}).
 *
 * Attach it to any controller to automatically guard actions:
 *
 * ```php
 * public function behaviors(): array
 * {
 *     return [
 *         'access' => [
 *             'class' => \malinichevvv\access\behaviors\AccessControlBehavior::class,
 *             // Optional — defaults to 'access' component:
 *             // 'component' => 'access',
 *             // Optional — custom "forbidden" handler:
 *             // 'denyCallback' => function (Action $action) { ... },
 *         ],
 *     ];
 * }
 * ```
 *
 * Rules are evaluated in this order:
 * 1. Class-level `#[RequirePermission]` attributes (all must pass)
 * 2. Class-level `#[RequireRole]` attributes (all must pass)
 * 3. Method-level `#[RequirePermission]` attributes (all must pass)
 * 4. Method-level `#[RequireRole]` attributes (all must pass)
 *
 * Guest users (unauthenticated) are always denied.
 */
class AccessControlBehavior extends Behavior
{
    /**
     * ID of the AccessManager application component.
     */
    public string $component = 'access';

    /**
     * Optional callback invoked when access is denied.
     * Signature: `function (Action $action): void`
     * When `null`, a {@see ForbiddenHttpException} is thrown.
     *
     * @var callable|null
     */
    public $denyCallback = null;

    public function events(): array
    {
        return [
            Controller::EVENT_BEFORE_ACTION => 'beforeAction',
        ];
    }

    /**
     * Reads PHP attributes from the controller class and current action method,
     * then checks permissions and roles for the authenticated user.
     *
     * @throws ForbiddenHttpException
     */
    public function beforeAction(ActionEvent $event): void
    {
        /** @var Controller $controller */
        $controller = $this->owner;
        $action     = $event->action;

        // Guests are never granted access through this behavior.
        if (Yii::$app->user->isGuest) {
            $this->deny($action, Yii::t('access', 'Access denied.'));
            $event->isValid = false;
            return;
        }

        $userId = (int) Yii::$app->user->id;
        /** @var AccessManager $am */
        $am = Yii::$app->get($this->component);

        $classRef  = new ReflectionClass($controller);
        $methodRef = $this->resolveActionMethod($classRef, $action);

        // ---- Permission checks ----
        /** @var RequirePermission[] $permAttrs */
        $permAttrs = array_merge(
            $this->getAttributes($classRef,  RequirePermission::class),
            $methodRef ? $this->getAttributes($methodRef, RequirePermission::class) : []
        );

        foreach ($permAttrs as $attr) {
            if (!$am->checkAccess($userId, $attr->permission)) {
                $msg = $attr->message
                    ?? Yii::t('access', 'You do not have the required permission: {permission}', ['permission' => $attr->permission]);
                $this->deny($action, $msg);
                $event->isValid = false;
                return;
            }
        }

        // ---- Role checks ----
        /** @var RequireRole[] $roleAttrs */
        $roleAttrs = array_merge(
            $this->getAttributes($classRef,  RequireRole::class),
            $methodRef ? $this->getAttributes($methodRef, RequireRole::class) : []
        );

        foreach ($roleAttrs as $attr) {
            if (!$am->hasRole($userId, $attr->roles)) {
                $msg = $attr->message
                    ?? Yii::t('access', 'You do not have the required role: {role}', ['role' => implode('|', $attr->roles)]);
                $this->deny($action, $msg);
                $event->isValid = false;
                return;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * Returns instantiated attribute objects of `$attrClass` from a reflector.
     *
     * @template T
     * @param ReflectionClass|ReflectionMethod $reflector
     * @param class-string<T>                  $attrClass
     * @return T[]
     */
    private function getAttributes(ReflectionClass|ReflectionMethod $reflector, string $attrClass): array
    {
        $result = [];
        foreach ($reflector->getAttributes($attrClass) as $attr) {
            $result[] = $attr->newInstance();
        }
        return $result;
    }

    /**
     * Resolves the controller method corresponding to the given action.
     * Returns `null` when the action is not an inline method (e.g. standalone Action class).
     *
     * Mirrors Yii's own inline-action naming so hyphenated action IDs
     * (e.g. `user-list` → `actionUserList`) are matched correctly — otherwise
     * method-level attributes on such actions would be silently skipped.
     */
    private function resolveActionMethod(ReflectionClass $classRef, Action $action): ?ReflectionMethod
    {
        $method = 'action' . str_replace(' ', '', ucwords(str_replace('-', ' ', $action->id)));
        if ($classRef->hasMethod($method)) {
            return $classRef->getMethod($method);
        }
        return null;
    }

    /**
     * Denies access either via `$denyCallback` or by throwing {@see ForbiddenHttpException}.
     *
     * @throws ForbiddenHttpException
     */
    private function deny(Action $action, string $message): void
    {
        if ($this->denyCallback !== null) {
            ($this->denyCallback)($action);
            return;
        }

        throw new ForbiddenHttpException($message);
    }
}

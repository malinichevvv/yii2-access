<?php

declare(strict_types=1);

namespace malinichevvv\access\tests\events;

use malinichevvv\access\AccessManager;
use malinichevvv\access\events\AccessCheckEvent;
use malinichevvv\access\events\PermissionEvent;
use malinichevvv\access\events\RoleEvent;
use malinichevvv\access\tests\TestCase;

/**
 * Verifies that AccessManager fires the correct events with the correct
 * properties, that `isHandled` short-circuits checkAccess(), and that
 * `isValid = false` in a before-event cancels the operation.
 */
class EventsTest extends TestCase
{
    // -------------------------------------------------------------------------
    // EVENT_BEFORE_CHECK_ACCESS
    // -------------------------------------------------------------------------

    public function testBeforeCheckAccess_fires_withCorrectProperties(): void
    {
        $captured = null;

        $this->am()->on(AccessManager::EVENT_BEFORE_CHECK_ACCESS, function (AccessCheckEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->checkAccess(42, 'some.perm');

        self::assertInstanceOf(AccessCheckEvent::class, $captured);
        self::assertSame(42, $captured->userId);
        self::assertSame('some.perm', $captured->permissionCode);
    }

    public function testBeforeCheckAccess_isHandled_true_returnsListenerResult(): void
    {
        // No DB data at all — listener short-circuits with true
        $this->am()->on(AccessManager::EVENT_BEFORE_CHECK_ACCESS, function (AccessCheckEvent $e) {
            $e->isHandled = true;
            $e->result    = true;
        });

        self::assertTrue($this->am()->checkAccess(99, 'any.perm'));
    }

    public function testBeforeCheckAccess_isHandled_true_withFalseResult(): void
    {
        $this->am()->on(AccessManager::EVENT_BEFORE_CHECK_ACCESS, function (AccessCheckEvent $e) {
            $e->isHandled = true;
            $e->result    = false;
        });

        self::assertFalse($this->am()->checkAccess(99, 'any.perm'));
    }

    public function testBeforeCheckAccess_isHandled_false_continuesNormally(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        // Listener does NOT set isHandled — normal DB check should proceed
        $this->am()->on(AccessManager::EVENT_BEFORE_CHECK_ACCESS, function (AccessCheckEvent $e) {
            // intentionally empty — no short-circuit
        });

        self::assertTrue($this->am()->checkAccess(1, 'orders.view'));
    }

    // -------------------------------------------------------------------------
    // EVENT_AFTER_CHECK_ACCESS
    // -------------------------------------------------------------------------

    public function testAfterCheckAccess_fires_withTrueResult(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        $capturedResult = null;

        $this->am()->on(AccessManager::EVENT_AFTER_CHECK_ACCESS, function (AccessCheckEvent $e) use (&$capturedResult) {
            $capturedResult = $e->result;
        });

        $this->am()->checkAccess(1, 'orders.view');

        self::assertTrue($capturedResult);
    }

    public function testAfterCheckAccess_fires_withFalseResult(): void
    {
        $capturedResult = null;

        $this->am()->on(AccessManager::EVENT_AFTER_CHECK_ACCESS, function (AccessCheckEvent $e) use (&$capturedResult) {
            $capturedResult = $e->result;
        });

        $this->am()->checkAccess(1, 'nonexistent.perm');

        self::assertFalse($capturedResult);
    }

    public function testAfterCheckAccess_carriesUserIdAndPermissionCode(): void
    {
        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_CHECK_ACCESS, function (AccessCheckEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->checkAccess(7, 'orders.create');

        self::assertSame(7, $captured->userId);
        self::assertSame('orders.create', $captured->permissionCode);
    }

    // -------------------------------------------------------------------------
    // EVENT_ACCESS_DENIED
    // -------------------------------------------------------------------------

    public function testAccessDenied_fires_whenCheckFails(): void
    {
        $fired = false;

        $this->am()->on(AccessManager::EVENT_ACCESS_DENIED, function () use (&$fired) {
            $fired = true;
        });

        $this->am()->checkAccess(1, 'nonexistent.perm');

        self::assertTrue($fired);
    }

    public function testAccessDenied_doesNotFire_whenCheckPasses(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        $fired = false;

        $this->am()->on(AccessManager::EVENT_ACCESS_DENIED, function () use (&$fired) {
            $fired = true;
        });

        $this->am()->checkAccess(1, 'orders.view');

        self::assertFalse($fired);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_ASSIGN_ROLE / EVENT_AFTER_ASSIGN_ROLE
    // -------------------------------------------------------------------------

    public function testBeforeAssignRole_fires_withCorrectProperties(): void
    {
        $roleId   = $this->seedRole('Editor', 'editor');
        $captured = null;

        $this->am()->on(AccessManager::EVENT_BEFORE_ASSIGN_ROLE, function (RoleEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->assignRole(5, $roleId);

        self::assertInstanceOf(RoleEvent::class, $captured);
        self::assertSame(5, $captured->userId);
        self::assertSame($roleId, $captured->roleId);
    }

    public function testBeforeAssignRole_isValid_false_cancels(): void
    {
        $roleId = $this->seedRole('Editor', 'editor');

        $this->am()->on(AccessManager::EVENT_BEFORE_ASSIGN_ROLE, function (RoleEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->assignRole(5, $roleId);

        self::assertFalse($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_user_roles WHERE user_id = 5'
        )->queryScalar();

        self::assertSame(0, $count);
    }

    public function testAfterAssignRole_fires_withCorrectProperties(): void
    {
        $roleId   = $this->seedRole('Editor', 'editor');
        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_ASSIGN_ROLE, function (RoleEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->assignRole(5, $roleId);

        self::assertInstanceOf(RoleEvent::class, $captured);
        self::assertSame(5, $captured->userId);
        self::assertSame($roleId, $captured->roleId);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_REVOKE_ROLE / EVENT_AFTER_REVOKE_ROLE
    // -------------------------------------------------------------------------

    public function testBeforeRevokeRole_isValid_false_cancels(): void
    {
        $roleId = $this->seedRole('Editor', 'editor');
        $this->seedUserRole(5, $roleId);

        $this->am()->on(AccessManager::EVENT_BEFORE_REVOKE_ROLE, function (RoleEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->revokeRole(5, $roleId);

        self::assertFalse($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_user_roles WHERE user_id = 5 AND role_id = :rid',
            [':rid' => $roleId]
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testAfterRevokeRole_fires(): void
    {
        $roleId = $this->seedRole('Editor', 'editor');
        $this->seedUserRole(5, $roleId);

        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_REVOKE_ROLE, function (RoleEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->revokeRole(5, $roleId);

        self::assertInstanceOf(RoleEvent::class, $captured);
        self::assertSame(5, $captured->userId);
        self::assertSame($roleId, $captured->roleId);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_CREATE_ROLE / EVENT_AFTER_CREATE_ROLE
    // -------------------------------------------------------------------------

    public function testBeforeCreateRole_fires_withData(): void
    {
        $captured = null;

        $this->am()->on(AccessManager::EVENT_BEFORE_CREATE_ROLE, function (RoleEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->createRole('Manager', 'manager');

        self::assertNotNull($captured);
        self::assertIsArray($captured->payload);
        self::assertSame('manager', $captured->payload['code']);
        self::assertSame('Manager', $captured->payload['name']);
    }

    public function testBeforeCreateRole_isValid_false_throwsException(): void
    {
        $this->am()->on(AccessManager::EVENT_BEFORE_CREATE_ROLE, function (RoleEvent $e) {
            $e->isValid = false;
        });

        $this->expectException(\Exception::class);

        $this->am()->createRole('Manager', 'manager');
    }

    public function testBeforeCreateRole_isValid_false_doesNotInsert(): void
    {
        $this->am()->on(AccessManager::EVENT_BEFORE_CREATE_ROLE, function (RoleEvent $e) {
            $e->isValid = false;
        });

        try {
            $this->am()->createRole('Manager', 'manager');
        } catch (\Exception) {
        }

        $count = (int) $this->db()->createCommand(
            "SELECT COUNT(*) FROM access_roles WHERE code = 'manager'"
        )->queryScalar();

        self::assertSame(0, $count);
    }

    public function testAfterCreateRole_fires_withNewId(): void
    {
        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_CREATE_ROLE, function (RoleEvent $e) use (&$captured) {
            $captured = $e;
        });

        $id = $this->am()->createRole('Manager', 'manager');

        self::assertNotNull($captured);
        self::assertSame($id, $captured->createdRoleId);
        self::assertSame($id, $captured->roleId);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_UPDATE_ROLE / EVENT_AFTER_UPDATE_ROLE
    // -------------------------------------------------------------------------

    public function testBeforeUpdateRole_isValid_false_cancels(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');

        $this->am()->on(AccessManager::EVENT_BEFORE_UPDATE_ROLE, function (RoleEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->updateRole($roleId, ['name' => 'Changed']);

        self::assertFalse($result);

        $name = $this->db()->createCommand(
            'SELECT name FROM access_roles WHERE id = :id',
            [':id' => $roleId]
        )->queryScalar();

        self::assertSame('Manager', $name);
    }

    public function testAfterUpdateRole_fires_withRoleId(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');

        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_UPDATE_ROLE, function (RoleEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->updateRole($roleId, ['name' => 'Senior Manager']);

        self::assertNotNull($captured);
        self::assertSame($roleId, $captured->roleId);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_DELETE_ROLE / EVENT_AFTER_DELETE_ROLE
    // -------------------------------------------------------------------------

    public function testBeforeDeleteRole_isValid_false_cancels(): void
    {
        $roleId = $this->seedRole('Temp', 'temp');

        $this->am()->on(AccessManager::EVENT_BEFORE_DELETE_ROLE, function (RoleEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->deleteRole($roleId);

        self::assertFalse($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_roles WHERE id = :id',
            [':id' => $roleId]
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testAfterDeleteRole_fires_withRoleId(): void
    {
        $roleId = $this->seedRole('Temp', 'temp');

        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_DELETE_ROLE, function (RoleEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->deleteRole($roleId);

        self::assertNotNull($captured);
        self::assertSame($roleId, $captured->roleId);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_ADD_ROLE_INHERITANCE / EVENT_AFTER_ADD_ROLE_INHERITANCE
    // -------------------------------------------------------------------------

    public function testBeforeAddRoleInheritance_isValid_false_cancels(): void
    {
        $parentId = $this->seedRole('Parent', 'parent');
        $childId  = $this->seedRole('Child', 'child');

        $this->am()->on(AccessManager::EVENT_BEFORE_ADD_ROLE_INHERITANCE, function (RoleEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->addRoleInheritance($parentId, $childId);

        self::assertFalse($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_role_includes WHERE parent_role_id = :p AND child_role_id = :c',
            [':p' => $parentId, ':c' => $childId]
        )->queryScalar();

        self::assertSame(0, $count);
    }

    public function testAfterAddRoleInheritance_fires_withIds(): void
    {
        $parentId = $this->seedRole('Parent', 'parent');
        $childId  = $this->seedRole('Child', 'child');

        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_ADD_ROLE_INHERITANCE, function (RoleEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->addRoleInheritance($parentId, $childId);

        self::assertNotNull($captured);
        self::assertSame($parentId, $captured->parentRoleId);
        self::assertSame($childId, $captured->childRoleId);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_REMOVE_ROLE_INHERITANCE / EVENT_AFTER_REMOVE_ROLE_INHERITANCE
    // -------------------------------------------------------------------------

    public function testBeforeRemoveRoleInheritance_isValid_false_cancels(): void
    {
        $parentId = $this->seedRole('Parent', 'parent');
        $childId  = $this->seedRole('Child', 'child');
        $this->seedRoleIncludes($parentId, $childId);

        $this->am()->on(AccessManager::EVENT_BEFORE_REMOVE_ROLE_INHERITANCE, function (RoleEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->removeRoleInheritance($parentId, $childId);

        self::assertFalse($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_role_includes WHERE parent_role_id = :p AND child_role_id = :c',
            [':p' => $parentId, ':c' => $childId]
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testAfterRemoveRoleInheritance_fires(): void
    {
        $parentId = $this->seedRole('Parent', 'parent');
        $childId  = $this->seedRole('Child', 'child');
        $this->seedRoleIncludes($parentId, $childId);

        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_REMOVE_ROLE_INHERITANCE, function (RoleEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->removeRoleInheritance($parentId, $childId);

        self::assertNotNull($captured);
        self::assertSame($parentId, $captured->parentRoleId);
        self::assertSame($childId, $captured->childRoleId);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_CREATE_PERMISSION / EVENT_AFTER_CREATE_PERMISSION
    // -------------------------------------------------------------------------

    public function testBeforeCreatePermission_isValid_false_throwsException(): void
    {
        $this->am()->on(AccessManager::EVENT_BEFORE_CREATE_PERMISSION, function (PermissionEvent $e) {
            $e->isValid = false;
        });

        $this->expectException(\Exception::class);

        $this->am()->createPermission('orders.create');
    }

    public function testAfterCreatePermission_fires_withCreatedId_andCode(): void
    {
        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_CREATE_PERMISSION, function (PermissionEvent $e) use (&$captured) {
            $captured = $e;
        });

        $id = $this->am()->createPermission('orders.delete');

        self::assertNotNull($captured);
        self::assertSame($id, $captured->createdPermissionId);
        self::assertSame($id, $captured->permissionId);
        self::assertSame('orders.delete', $captured->permissionCode);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_UPDATE_PERMISSION / EVENT_AFTER_UPDATE_PERMISSION
    // -------------------------------------------------------------------------

    public function testBeforeUpdatePermission_isValid_false_cancels(): void
    {
        $permId = $this->seedPermission('orders.view', 'View orders');

        $this->am()->on(AccessManager::EVENT_BEFORE_UPDATE_PERMISSION, function (PermissionEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->updatePermission($permId, ['description' => 'Changed']);

        self::assertFalse($result);

        $desc = $this->db()->createCommand(
            'SELECT description FROM access_permissions WHERE id = :id',
            [':id' => $permId]
        )->queryScalar();

        self::assertSame('View orders', $desc);
    }

    public function testAfterUpdatePermission_fires(): void
    {
        $permId   = $this->seedPermission('orders.view');
        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_UPDATE_PERMISSION, function (PermissionEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->updatePermission($permId, ['description' => 'View all orders']);

        self::assertNotNull($captured);
        self::assertSame($permId, $captured->permissionId);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_DELETE_PERMISSION / EVENT_AFTER_DELETE_PERMISSION
    // -------------------------------------------------------------------------

    public function testBeforeDeletePermission_isValid_false_cancels(): void
    {
        $permId = $this->seedPermission('orders.archive');

        $this->am()->on(AccessManager::EVENT_BEFORE_DELETE_PERMISSION, function (PermissionEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->deletePermission($permId);

        self::assertFalse($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_permissions WHERE id = :id',
            [':id' => $permId]
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testAfterDeletePermission_fires(): void
    {
        $permId = $this->seedPermission('orders.archive');
        $fired  = false;

        $this->am()->on(AccessManager::EVENT_AFTER_DELETE_PERMISSION, function (PermissionEvent $e) use (&$fired, $permId) {
            $fired = true;
            self::assertSame($permId, $e->permissionId);
        });

        $this->am()->deletePermission($permId);

        self::assertTrue($fired);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_ADD_PERMISSION_TO_ROLE / EVENT_AFTER_ADD_PERMISSION_TO_ROLE
    // -------------------------------------------------------------------------

    public function testBeforeAddPermissionToRole_isValid_false_cancels(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('orders.approve');

        $this->am()->on(AccessManager::EVENT_BEFORE_ADD_PERMISSION_TO_ROLE, function (PermissionEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->addPermissionToRole($roleId, $permId);

        self::assertFalse($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_role_permissions WHERE role_id = :r AND permission_id = :p',
            [':r' => $roleId, ':p' => $permId]
        )->queryScalar();

        self::assertSame(0, $count);
    }

    public function testAfterAddPermissionToRole_fires_withIds(): void
    {
        $roleId   = $this->seedRole('Manager', 'manager');
        $permId   = $this->seedPermission('orders.approve');
        $captured = null;

        $this->am()->on(AccessManager::EVENT_AFTER_ADD_PERMISSION_TO_ROLE, function (PermissionEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->addPermissionToRole($roleId, $permId);

        self::assertNotNull($captured);
        self::assertSame($roleId, $captured->roleId);
        self::assertSame($permId, $captured->permissionId);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_REMOVE_PERMISSION_FROM_ROLE / EVENT_AFTER_REMOVE_PERMISSION_FROM_ROLE
    // -------------------------------------------------------------------------

    public function testBeforeRemovePermissionFromRole_isValid_false_cancels(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('orders.approve');
        $this->seedRolePermission($roleId, $permId);

        $this->am()->on(AccessManager::EVENT_BEFORE_REMOVE_PERMISSION_FROM_ROLE, function (PermissionEvent $e) {
            $e->isValid = false;
        });

        $result = $this->am()->removePermissionFromRole($roleId, $permId);

        self::assertFalse($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_role_permissions WHERE role_id = :r AND permission_id = :p',
            [':r' => $roleId, ':p' => $permId]
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testAfterRemovePermissionFromRole_fires(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('orders.approve');
        $this->seedRolePermission($roleId, $permId);

        $fired = false;

        $this->am()->on(AccessManager::EVENT_AFTER_REMOVE_PERMISSION_FROM_ROLE, function (PermissionEvent $e) use (&$fired, $roleId, $permId) {
            $fired = true;
            self::assertSame($roleId, $e->roleId);
            self::assertSame($permId, $e->permissionId);
        });

        $this->am()->removePermissionFromRole($roleId, $permId);

        self::assertTrue($fired);
    }

    // -------------------------------------------------------------------------
    // Multiple listeners
    // -------------------------------------------------------------------------

    public function testMultipleListeners_allFire_inOrder(): void
    {
        $calls = [];

        $this->am()->on(AccessManager::EVENT_AFTER_CHECK_ACCESS, function () use (&$calls) { $calls[] = 1; });
        $this->am()->on(AccessManager::EVENT_AFTER_CHECK_ACCESS, function () use (&$calls) { $calls[] = 2; });
        $this->am()->on(AccessManager::EVENT_AFTER_CHECK_ACCESS, function () use (&$calls) { $calls[] = 3; });

        $this->am()->checkAccess(1, 'any.perm');

        self::assertSame([1, 2, 3], $calls);
    }

    // -------------------------------------------------------------------------
    // EVENT_BEFORE_CHECK_ACCESS with params
    // -------------------------------------------------------------------------

    public function testBeforeCheckAccess_params_passedToEvent(): void
    {
        $params   = ['company_id' => 5, 'context' => 'order'];
        $captured = null;

        $this->am()->on(AccessManager::EVENT_BEFORE_CHECK_ACCESS, function (AccessCheckEvent $e) use (&$captured) {
            $captured = $e;
        });

        $this->am()->checkAccess(1, 'orders.view', $params);

        self::assertSame($params, $captured->params);
    }
}

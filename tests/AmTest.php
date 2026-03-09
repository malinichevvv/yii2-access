<?php

declare(strict_types=1);

namespace malinichevvv\access\tests;

use malinichevvv\access\Am;
use malinichevvv\access\AccessManager;

/**
 * Verifies that the Am static facade correctly proxies all calls
 * to the underlying `access` application component.
 */
class AmTest extends TestCase
{
    // -------------------------------------------------------------------------
    // Component accessor
    // -------------------------------------------------------------------------

    public function testComponent_returnsSameInstance(): void
    {
        self::assertSame($this->am(), Am::component());
    }

    public function testComponent_returnsAccessManagerInstance(): void
    {
        self::assertInstanceOf(AccessManager::class, Am::component());
    }

    // -------------------------------------------------------------------------
    // Access checks
    // -------------------------------------------------------------------------

    public function testCheckAccess_granted(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        self::assertTrue(Am::checkAccess(1, 'orders.view'));
    }

    public function testCheckAccess_denied_noRole(): void
    {
        self::assertFalse(Am::checkAccess(2, 'orders.view'));
    }

    public function testCheckAccess_denied_wrongPermission(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        self::assertFalse(Am::checkAccess(1, 'orders.delete'));
    }

    public function testCheckMultipleAccess_delegates(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        $result = Am::checkMultipleAccess(1, ['orders.view', 'orders.delete']);

        self::assertIsArray($result);
        self::assertTrue($result['orders.view']);
        self::assertFalse($result['orders.delete']);
    }

    public function testHasPermission_delegates(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        self::assertTrue(Am::hasPermission(1, 'orders.view'));
        self::assertFalse(Am::hasPermission(1, 'orders.delete'));
        self::assertFalse(Am::hasPermission(2, 'orders.view'));
    }

    public function testHasRole_delegates(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $this->seedUserRole(1, $roleId);

        self::assertTrue(Am::hasRole(1, 'admin'));
        self::assertFalse(Am::hasRole(1, 'manager'));
        self::assertFalse(Am::hasRole(2, 'admin'));
    }

    // -------------------------------------------------------------------------
    // User queries
    // -------------------------------------------------------------------------

    public function testGetEffectiveRoles_delegates(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $this->seedUserRole(1, $roleId);

        $roles = Am::getEffectiveRoles(1);

        // getEffectiveRoles returns an array of role IDs (int[])
        self::assertCount(1, $roles);
        self::assertSame($roleId, $roles[0]);
    }

    public function testGetDirectRoles_delegates(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $this->seedUserRole(1, $roleId);

        $roles = Am::getDirectRoles(1);

        // getDirectRoles returns an array of role IDs (int[])
        self::assertCount(1, $roles);
        self::assertSame($roleId, $roles[0]);
    }

    public function testGetDirectRoles_emptyForUnknownUser(): void
    {
        self::assertEmpty(Am::getDirectRoles(999));
    }

    public function testGetUserPermissions_delegates(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        $perms = Am::getUserPermissions(1);

        self::assertContains('orders.view', $perms);
    }

    public function testGetUserPermissionsDetailed_delegates(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view', 'View orders');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        $perms = Am::getUserPermissionsDetailed(1);

        self::assertNotEmpty($perms);
        $codes = array_column($perms, 'code');
        self::assertContains('orders.view', $codes);
    }

    // -------------------------------------------------------------------------
    // Role management
    // -------------------------------------------------------------------------

    public function testAssignRole_delegates(): void
    {
        $roleId = $this->seedRole('Editor', 'editor');

        $result = Am::assignRole(10, $roleId);

        self::assertTrue($result);
        self::assertTrue(Am::hasRole(10, 'editor'));
    }

    public function testAssignRole_idempotent(): void
    {
        $roleId = $this->seedRole('Editor', 'editor');

        Am::assignRole(10, $roleId);
        $result = Am::assignRole(10, $roleId); // second call

        self::assertTrue($result);
    }

    public function testRevokeRole_delegates(): void
    {
        $roleId = $this->seedRole('Editor', 'editor');
        $this->seedUserRole(10, $roleId);

        $result = Am::revokeRole(10, $roleId);

        self::assertTrue($result);
        self::assertFalse(Am::hasRole(10, 'editor'));
    }

    public function testRevokeRole_nonexistent_returnsFalse(): void
    {
        $roleId = $this->seedRole('Editor', 'editor');

        $result = Am::revokeRole(99, $roleId);

        self::assertFalse($result);
    }

    public function testCreateRole_delegates(): void
    {
        $id = Am::createRole('Manager', 'manager', 'Manages things');

        self::assertGreaterThan(0, $id);

        $count = (int) $this->db()->createCommand(
            "SELECT COUNT(*) FROM access_roles WHERE code = 'manager'"
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testUpdateRole_delegates(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');

        $result = Am::updateRole($roleId, ['name' => 'Senior Manager']);

        self::assertTrue($result);

        $name = $this->db()->createCommand(
            'SELECT name FROM access_roles WHERE id = :id',
            [':id' => $roleId]
        )->queryScalar();

        self::assertSame('Senior Manager', $name);
    }

    public function testDeleteRole_delegates(): void
    {
        $roleId = $this->seedRole('Temp', 'temp');

        $result = Am::deleteRole($roleId);

        self::assertTrue($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_roles WHERE id = :id',
            [':id' => $roleId]
        )->queryScalar();

        self::assertSame(0, $count);
    }

    // -------------------------------------------------------------------------
    // Role hierarchy
    // -------------------------------------------------------------------------

    public function testAddRoleInheritance_delegates(): void
    {
        $parentId = $this->seedRole('Senior', 'senior');
        $childId  = $this->seedRole('Junior', 'junior');

        $result = Am::addRoleInheritance($parentId, $childId);

        self::assertTrue($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_role_includes WHERE parent_role_id = :p AND child_role_id = :c',
            [':p' => $parentId, ':c' => $childId]
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testRemoveRoleInheritance_delegates(): void
    {
        $parentId = $this->seedRole('Senior', 'senior');
        $childId  = $this->seedRole('Junior', 'junior');
        $this->seedRoleIncludes($parentId, $childId);

        $result = Am::removeRoleInheritance($parentId, $childId);

        self::assertTrue($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_role_includes WHERE parent_role_id = :p AND child_role_id = :c',
            [':p' => $parentId, ':c' => $childId]
        )->queryScalar();

        self::assertSame(0, $count);
    }

    public function testCanInherit_validPair_returnsTrue(): void
    {
        $r1 = $this->seedRole('R1', 'r1');
        $r2 = $this->seedRole('R2', 'r2');

        self::assertTrue(Am::canInherit($r1, $r2));
    }

    public function testCanInherit_selfInheritance_returnsFalse(): void
    {
        $r1 = $this->seedRole('R1', 'r1');

        self::assertFalse(Am::canInherit($r1, $r1));
    }

    public function testGetParentRoles_delegates(): void
    {
        $parentId = $this->seedRole('Parent', 'parent');
        $childId  = $this->seedRole('Child', 'child');
        $this->seedRoleIncludes($parentId, $childId);

        $parents = Am::getParentRoles($childId);

        self::assertCount(1, $parents);
        self::assertSame('parent', $parents[0]['code']);
    }

    public function testGetChildRoles_delegates(): void
    {
        $parentId = $this->seedRole('Parent', 'parent');
        $childId  = $this->seedRole('Child', 'child');
        $this->seedRoleIncludes($parentId, $childId);

        $children = Am::getChildRoles($parentId);

        self::assertCount(1, $children);
        self::assertSame('child', $children[0]['code']);
    }

    // -------------------------------------------------------------------------
    // Permission management
    // -------------------------------------------------------------------------

    public function testCreatePermission_delegates(): void
    {
        $id = Am::createPermission('invoices.send', 'Send invoices');

        self::assertGreaterThan(0, $id);

        $count = (int) $this->db()->createCommand(
            "SELECT COUNT(*) FROM access_permissions WHERE code = 'invoices.send'"
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testUpdatePermission_delegates(): void
    {
        $permId = $this->seedPermission('invoices.view', 'View');

        $result = Am::updatePermission($permId, ['description' => 'View invoices']);

        self::assertTrue($result);

        $desc = $this->db()->createCommand(
            'SELECT description FROM access_permissions WHERE id = :id',
            [':id' => $permId]
        )->queryScalar();

        self::assertSame('View invoices', $desc);
    }

    public function testDeletePermission_delegates(): void
    {
        $permId = $this->seedPermission('invoices.delete');

        $result = Am::deletePermission($permId);

        self::assertTrue($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_permissions WHERE id = :id',
            [':id' => $permId]
        )->queryScalar();

        self::assertSame(0, $count);
    }

    public function testAddPermissionToRole_delegates(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('orders.approve');

        $result = Am::addPermissionToRole($roleId, $permId);

        self::assertTrue($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_role_permissions WHERE role_id = :r AND permission_id = :p',
            [':r' => $roleId, ':p' => $permId]
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testRemovePermissionFromRole_delegates(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('orders.approve');
        $this->seedRolePermission($roleId, $permId);

        $result = Am::removePermissionFromRole($roleId, $permId);

        self::assertTrue($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_role_permissions WHERE role_id = :r AND permission_id = :p',
            [':r' => $roleId, ':p' => $permId]
        )->queryScalar();

        self::assertSame(0, $count);
    }

    // -------------------------------------------------------------------------
    // Permission groups
    // -------------------------------------------------------------------------

    public function testCreatePermissionGroup_delegates(): void
    {
        $id = Am::createPermissionGroup('Orders', 'order', 'Order permissions');

        self::assertGreaterThan(0, $id);

        $count = (int) $this->db()->createCommand(
            "SELECT COUNT(*) FROM access_permission_groups WHERE module = 'order'"
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testDeletePermissionGroup_delegates(): void
    {
        $id     = Am::createPermissionGroup('Invoices', 'invoice');
        $result = Am::deletePermissionGroup($id);

        self::assertTrue($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_permission_groups WHERE id = :id',
            [':id' => $id]
        )->queryScalar();

        self::assertSame(0, $count);
    }

    // -------------------------------------------------------------------------
    // Dynamic rules
    // -------------------------------------------------------------------------

    public function testAddDynamicRule_delegates(): void
    {
        $permId = $this->seedPermission('orders.approve');

        $result = Am::addDynamicRule($permId, 'access_test_rule_grant', 'Always allow');

        self::assertTrue($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_dynamic_rules WHERE permission_id = :id',
            [':id' => $permId]
        )->queryScalar();

        self::assertSame(1, $count);
    }

    public function testRemoveDynamicRule_delegates(): void
    {
        $permId = $this->seedPermission('orders.approve');
        Am::addDynamicRule($permId, 'access_test_rule_grant');

        $result = Am::removeDynamicRule($permId);

        self::assertTrue($result);

        $count = (int) $this->db()->createCommand(
            'SELECT COUNT(*) FROM access_dynamic_rules WHERE permission_id = :id',
            [':id' => $permId]
        )->queryScalar();

        self::assertSame(0, $count);
    }

    // -------------------------------------------------------------------------
    // Analytics
    // -------------------------------------------------------------------------

    public function testCompareUsersAccess_delegates(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $permId = $this->seedPermission('orders.view');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        $result = Am::compareUsersAccess(1, 2);

        self::assertArrayHasKey('only_user1', $result);
        self::assertArrayHasKey('only_user2', $result);
        self::assertArrayHasKey('common', $result);
        self::assertContains('orders.view', $result['only_user1']);
        self::assertEmpty($result['only_user2']);
        self::assertEmpty($result['common']);
    }

    // -------------------------------------------------------------------------
    // Multi-tenant
    // -------------------------------------------------------------------------

    public function testGetRolesByCompany_delegates(): void
    {
        $this->seedRole('Company Admin', 'cadmin', false, false, 42);
        $this->seedRole('Global Admin', 'gadmin'); // no company

        $roles = Am::getRolesByCompany(42);

        self::assertCount(1, $roles);
        self::assertSame('cadmin', $roles[0]['code']);
    }

    public function testGetRoleByCompanyWithCode_found(): void
    {
        $this->seedRole('Company Admin', 'cadmin', false, false, 42);

        $role = Am::getRoleByCompanyWithCode(42, 'cadmin');

        self::assertNotNull($role);
        self::assertSame('cadmin', $role['code']);
    }

    public function testGetRoleByCompanyWithCode_notFound_returnsNull(): void
    {
        self::assertNull(Am::getRoleByCompanyWithCode(42, 'nonexistent'));
    }

    // -------------------------------------------------------------------------
    // Cache
    // -------------------------------------------------------------------------

    public function testClearRequestCache_delegates_doesNotThrow(): void
    {
        Am::clearRequestCache();
        self::assertTrue(true); // no exception
    }
}

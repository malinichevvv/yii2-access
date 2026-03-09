<?php

declare(strict_types=1);

namespace malinichevvv\access\tests;

use malinichevvv\access\AccessManager;

/**
 * Tests for the core AccessManager component.
 *
 * Each test runs against a fresh in-memory SQLite database (see TestCase).
 */
class AccessManagerTest extends TestCase
{
    // =========================================================================
    // checkAccess / hasPermission
    // =========================================================================

    public function testCheckAccess_userWithNoRoles_returnsFalse(): void
    {
        $this->seedPermission('order.create');

        self::assertFalse($this->am()->checkAccess(1, 'order.create'));
    }

    public function testCheckAccess_withDirectPermission_returnsTrue(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.create');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId);

        self::assertTrue($this->am()->checkAccess(1, 'order.create'));
    }

    public function testCheckAccess_differentPermission_returnsFalse(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.create');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId);

        self::assertFalse($this->am()->checkAccess(1, 'order.delete'));
    }

    public function testCheckAccess_throughInheritedRole_returnsTrue(): void
    {
        // admin inherits manager; user assigned manager, admin has the permission
        $managerId = $this->seedRole('Manager', 'manager');
        $adminId   = $this->seedRole('Admin',   'admin');
        $permId    = $this->seedPermission('settings.manage');

        // admin is the parent, manager is the child — manager inherits admin
        $this->seedRoleIncludes($adminId, $managerId);
        $this->seedUserRole(1, $managerId);
        $this->seedRolePermission($adminId, $permId);

        self::assertTrue($this->am()->checkAccess(1, 'settings.manage'));
    }

    public function testCheckAccess_deepInheritanceChain_returnsTrue(): void
    {
        // operator → manager → admin (operator inherits all)
        $adminId    = $this->seedRole('Admin',    'admin');
        $managerId  = $this->seedRole('Manager',  'manager');
        $operatorId = $this->seedRole('Operator', 'operator');
        $permId     = $this->seedPermission('report.view');

        $this->seedRoleIncludes($adminId,   $managerId);   // manager inherits admin
        $this->seedRoleIncludes($managerId, $operatorId);  // operator inherits manager
        $this->seedUserRole(1, $operatorId);
        $this->seedRolePermission($adminId, $permId);      // permission sits on admin

        self::assertTrue($this->am()->checkAccess(1, 'report.view'));
    }

    public function testHasPermission_aliasesCheckAccess(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.create');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId);

        self::assertTrue($this->am()->hasPermission(1, 'order.create'));
        self::assertFalse($this->am()->hasPermission(1, 'order.delete'));
    }

    // =========================================================================
    // checkMultipleAccess
    // =========================================================================

    public function testCheckMultipleAccess_returnsCorrectMap(): void
    {
        $roleId  = $this->seedRole('Manager', 'manager');
        $permId1 = $this->seedPermission('order.create');
        $permId2 = $this->seedPermission('order.view');
        $this->seedPermission('order.delete');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId1);
        $this->seedRolePermission($roleId, $permId2);

        $result = $this->am()->checkMultipleAccess(1, ['order.create', 'order.view', 'order.delete']);

        self::assertTrue($result['order.create']);
        self::assertTrue($result['order.view']);
        self::assertFalse($result['order.delete']);
    }

    // =========================================================================
    // hasRole
    // =========================================================================

    public function testHasRole_withDirectRole_returnsTrue(): void
    {
        $roleId = $this->seedRole('Admin', 'admin');
        $this->seedUserRole(1, $roleId);

        self::assertTrue($this->am()->hasRole(1, 'admin'));
    }

    public function testHasRole_withoutRole_returnsFalse(): void
    {
        $this->seedRole('Admin', 'admin');

        self::assertFalse($this->am()->hasRole(1, 'admin'));
    }

    public function testHasRole_withArrayOfCodes_trueIfAnyMatch(): void
    {
        $managerId = $this->seedRole('Manager', 'manager');
        $this->seedRole('Admin', 'admin');
        $this->seedUserRole(1, $managerId);

        self::assertTrue($this->am()->hasRole(1, ['admin', 'manager']));
        self::assertFalse($this->am()->hasRole(1, ['admin', 'super_admin']));
    }

    // =========================================================================
    // getEffectiveRoles / getDirectRoles
    // =========================================================================

    public function testGetDirectRoles_returnsOnlyDirectlyAssigned(): void
    {
        $managerId = $this->seedRole('Manager', 'manager');
        $adminId   = $this->seedRole('Admin',   'admin');
        $this->seedRoleIncludes($adminId, $managerId);
        $this->seedUserRole(1, $managerId);

        self::assertEqualsCanonicalizing([$managerId], $this->am()->getDirectRoles(1));
    }

    public function testGetEffectiveRoles_includesParentRoles(): void
    {
        $managerId = $this->seedRole('Manager', 'manager');
        $adminId   = $this->seedRole('Admin',   'admin');
        $this->seedRoleIncludes($adminId, $managerId);
        $this->seedUserRole(1, $managerId);

        $effective = $this->am()->getEffectiveRoles(1);
        self::assertContains($managerId, $effective);
        self::assertContains($adminId,   $effective);
    }

    public function testGetEffectiveRoles_noRoles_returnsEmpty(): void
    {
        self::assertSame([], $this->am()->getEffectiveRoles(999));
    }

    // =========================================================================
    // getUserPermissions
    // =========================================================================

    public function testGetUserPermissions_returnsAllCodes(): void
    {
        $roleId  = $this->seedRole('Manager', 'manager');
        $permId1 = $this->seedPermission('order.create');
        $permId2 = $this->seedPermission('order.view');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId1);
        $this->seedRolePermission($roleId, $permId2);

        $permissions = $this->am()->getUserPermissions(1);

        self::assertContains('order.create', $permissions);
        self::assertContains('order.view',   $permissions);
        self::assertCount(2, $permissions);
    }

    public function testGetUserPermissions_includesInheritedPermissions(): void
    {
        $managerId = $this->seedRole('Manager', 'manager');
        $adminId   = $this->seedRole('Admin',   'admin');
        $permId    = $this->seedPermission('settings.manage');
        $this->seedRoleIncludes($adminId, $managerId);
        $this->seedUserRole(1, $managerId);
        $this->seedRolePermission($adminId, $permId);

        self::assertContains('settings.manage', $this->am()->getUserPermissions(1));
    }

    // =========================================================================
    // Request-level cache
    // =========================================================================

    public function testRequestCache_secondCallDoesNotHitDb(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.create');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId);

        // First call — populates request cache
        $first = $this->am()->checkAccess(1, 'order.create');

        // Delete assignment from DB — if cache works, result won't change
        $this->db()->createCommand()->delete('access_user_roles', ['user_id' => 1])->execute();
        $this->am()->clearRequestCache(); // clear only request cache, not persistent

        // Persistent cache should still return true (we only cleared request cache)
        $second = $this->am()->checkAccess(1, 'order.create');

        self::assertTrue($first);
        self::assertTrue($second); // came from persistent cache
    }

    public function testClearRequestCache_forcesRecheckOnNextCall(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.create');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId);

        self::assertTrue($this->am()->checkAccess(1, 'order.create'));

        // Rebuild with caching disabled to isolate request cache
        $am = new AccessManager(['db' => 'db', 'cache' => false, 'enableAuditLog' => false]);

        // Remove assignment from DB
        $this->db()->createCommand()->delete('access_user_roles', ['user_id' => 1])->execute();
        $am->clearRequestCache();

        self::assertFalse($am->checkAccess(1, 'order.create'));
    }

    // =========================================================================
    // Role assignment / revocation
    // =========================================================================

    public function testAssignRole_insertsRow(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $result = $this->am()->assignRole(1, $roleId);

        self::assertTrue($result);
        self::assertSame([$roleId], $this->am()->getDirectRoles(1));
    }

    public function testAssignRole_isIdempotent(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $this->am()->assignRole(1, $roleId);
        $result = $this->am()->assignRole(1, $roleId); // second call

        self::assertTrue($result);
        $count = (int) (new \yii\db\Query())
            ->from('access_user_roles')
            ->where(['user_id' => 1, 'role_id' => $roleId])
            ->count('*', $this->db());
        self::assertSame(1, $count);
    }

    public function testRevokeRole_removesRow(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $this->am()->assignRole(1, $roleId);

        $result = $this->am()->revokeRole(1, $roleId);

        self::assertTrue($result);
        self::assertSame([], $this->am()->getDirectRoles(1));
    }

    public function testRevokeRole_nonExistent_returnsFalse(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');

        self::assertFalse($this->am()->revokeRole(1, $roleId));
    }

    // =========================================================================
    // Role CRUD
    // =========================================================================

    public function testCreateRole_returnsNewId(): void
    {
        $id = $this->am()->createRole('Editor', 'editor', 'Can edit content');

        self::assertGreaterThan(0, $id);
        $row = (new \yii\db\Query())->from('access_roles')->where(['id' => $id])->one($this->db());
        self::assertSame('editor', $row['code']);
        self::assertSame('Editor', $row['name']);
    }

    public function testUpdateRole_changesName(): void
    {
        $id = $this->am()->createRole('Editor', 'editor');
        $this->am()->updateRole($id, ['name' => 'Senior Editor']);

        $row = (new \yii\db\Query())->from('access_roles')->where(['id' => $id])->one($this->db());
        self::assertSame('Senior Editor', $row['name']);
    }

    public function testDeleteRole_systemRole_throwsException(): void
    {
        $id = $this->seedRole('Admin', 'admin', isSystem: true);

        $this->expectException(\Exception::class);
        $this->am()->deleteRole($id);
    }

    public function testDeleteRole_removesRoleAndRelations(): void
    {
        $roleId = $this->seedRole('Editor', 'editor');
        $permId = $this->seedPermission('post.edit');
        $this->seedRolePermission($roleId, $permId);
        $this->seedUserRole(1, $roleId);

        $this->am()->deleteRole($roleId);

        $exists = (new \yii\db\Query())
            ->from('access_roles')
            ->where(['id' => $roleId])
            ->exists($this->db());
        self::assertFalse($exists);

        $urExists = (new \yii\db\Query())
            ->from('access_user_roles')
            ->where(['role_id' => $roleId])
            ->exists($this->db());
        self::assertFalse($urExists);
    }

    // =========================================================================
    // Role inheritance
    // =========================================================================

    public function testCanInherit_selfReference_returnsFalse(): void
    {
        $id = $this->seedRole('Admin', 'admin');

        self::assertFalse($this->am()->canInherit($id, $id));
    }

    public function testCanInherit_wouldCreateCycle_returnsFalse(): void
    {
        $a = $this->seedRole('A', 'a');
        $b = $this->seedRole('B', 'b');
        // B already has A as parent → making A inherit B would create a cycle
        $this->seedRoleIncludes($a, $b);

        self::assertFalse($this->am()->canInherit($b, $a));
    }

    public function testCanInherit_validLink_returnsTrue(): void
    {
        $a = $this->seedRole('A', 'a');
        $b = $this->seedRole('B', 'b');

        self::assertTrue($this->am()->canInherit($a, $b));
    }

    public function testAddRoleInheritance_circular_throwsException(): void
    {
        $a = $this->seedRole('A', 'a');
        $b = $this->seedRole('B', 'b');
        $this->am()->addRoleInheritance($a, $b); // B inherits A

        $this->expectException(\Exception::class);
        $this->am()->addRoleInheritance($b, $a); // A inherits B — circular!
    }

    public function testAddRoleInheritance_isIdempotent(): void
    {
        $a = $this->seedRole('A', 'a');
        $b = $this->seedRole('B', 'b');
        $this->am()->addRoleInheritance($a, $b);
        $result = $this->am()->addRoleInheritance($a, $b); // second call

        self::assertTrue($result);
        $count = (int) (new \yii\db\Query())
            ->from('access_role_includes')
            ->where(['parent_role_id' => $a, 'child_role_id' => $b])
            ->count('*', $this->db());
        self::assertSame(1, $count);
    }

    public function testRemoveRoleInheritance_removesLink(): void
    {
        $a = $this->seedRole('A', 'a');
        $b = $this->seedRole('B', 'b');
        $this->am()->addRoleInheritance($a, $b);

        $result = $this->am()->removeRoleInheritance($a, $b);

        self::assertTrue($result);
        $exists = (new \yii\db\Query())
            ->from('access_role_includes')
            ->where(['parent_role_id' => $a, 'child_role_id' => $b])
            ->exists($this->db());
        self::assertFalse($exists);
    }

    public function testGetParentRoles_direct(): void
    {
        $admin   = $this->seedRole('Admin',   'admin');
        $manager = $this->seedRole('Manager', 'manager');
        $this->seedRoleIncludes($admin, $manager); // manager inherits admin

        $parents = $this->am()->getParentRoles($manager);
        $codes   = array_column($parents, 'code');
        self::assertContains('admin', $codes);
        self::assertNotContains('manager', $codes);
    }

    public function testGetChildRoles_direct(): void
    {
        $admin   = $this->seedRole('Admin',   'admin');
        $manager = $this->seedRole('Manager', 'manager');
        $this->seedRoleIncludes($admin, $manager); // manager inherits admin

        $children = $this->am()->getChildRoles($admin);
        $codes    = array_column($children, 'code');
        self::assertContains('manager', $codes);
        self::assertNotContains('admin', $codes);
    }

    // =========================================================================
    // Permission CRUD
    // =========================================================================

    public function testCreatePermission_returnsId(): void
    {
        $id = $this->am()->createPermission('order.create', 'Create an order');

        self::assertGreaterThan(0, $id);
        $row = (new \yii\db\Query())->from('access_permissions')->where(['id' => $id])->one($this->db());
        self::assertSame('order.create', $row['code']);
    }

    public function testUpdatePermission_changesDescription(): void
    {
        $id = $this->am()->createPermission('order.create');
        $this->am()->updatePermission($id, ['description' => 'New description']);

        $row = (new \yii\db\Query())->from('access_permissions')->where(['id' => $id])->one($this->db());
        self::assertSame('New description', $row['description']);
    }

    public function testDeletePermission_removesPermissionAndLinks(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->am()->createPermission('order.create');
        $this->am()->addPermissionToRole($roleId, $permId);

        $this->am()->deletePermission($permId);

        self::assertFalse(
            (new \yii\db\Query())->from('access_permissions')->where(['id' => $permId])->exists($this->db())
        );
        self::assertFalse(
            (new \yii\db\Query())->from('access_role_permissions')->where(['permission_id' => $permId])->exists($this->db())
        );
    }

    // =========================================================================
    // Permission to role
    // =========================================================================

    public function testAddPermissionToRole_isIdempotent(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.view');
        $this->am()->addPermissionToRole($roleId, $permId);
        $result = $this->am()->addPermissionToRole($roleId, $permId); // second call

        self::assertTrue($result);
        $count = (int) (new \yii\db\Query())
            ->from('access_role_permissions')
            ->where(['role_id' => $roleId, 'permission_id' => $permId])
            ->count('*', $this->db());
        self::assertSame(1, $count);
    }

    public function testRemovePermissionFromRole_removesLink(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.view');
        $this->am()->addPermissionToRole($roleId, $permId);

        $result = $this->am()->removePermissionFromRole($roleId, $permId);

        self::assertTrue($result);
        self::assertFalse(
            (new \yii\db\Query())->from('access_role_permissions')
                ->where(['role_id' => $roleId, 'permission_id' => $permId])
                ->exists($this->db())
        );
    }

    // =========================================================================
    // Permission groups
    // =========================================================================

    public function testCreatePermissionGroup_returnsId(): void
    {
        $id = $this->am()->createPermissionGroup('Orders', 'crm', 'Order management');

        self::assertGreaterThan(0, $id);
    }

    public function testDeletePermissionGroup_withPermissions_throwsException(): void
    {
        $groupId = $this->am()->createPermissionGroup('Orders', 'crm');
        $this->am()->createPermission('order.view', '', $groupId);

        $this->expectException(\Exception::class);
        $this->am()->deletePermissionGroup($groupId);
    }

    public function testDeletePermissionGroup_empty_succeeds(): void
    {
        $groupId = $this->am()->createPermissionGroup('Empty Group', 'crm');

        self::assertTrue($this->am()->deletePermissionGroup($groupId));
    }

    // =========================================================================
    // Dynamic rules
    // =========================================================================

    public function testDynamicRule_grantingCallback_returnsTrue(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.approve');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId);

        // Callback always returns true
        $this->am()->addDynamicRule($permId, 'access_test_rule_grant', 'always true');

        self::assertTrue($this->am()->checkAccess(1, 'order.approve', []));
    }

    public function testDynamicRule_denyingCallback_returnsFalse(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.delete');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId);

        // Callback always returns false
        $this->am()->addDynamicRule($permId, 'access_test_rule_deny', 'always false for int userId');

        // Static check passes (user has the permission), dynamic rule denies
        self::assertFalse($this->am()->checkAccess(1, 'order.delete', []));
    }

    public function testRemoveDynamicRule_restoresStaticBehavior(): void
    {
        $roleId = $this->seedRole('Manager', 'manager');
        $permId = $this->seedPermission('order.delete');
        $this->seedUserRole(1, $roleId);
        $this->seedRolePermission($roleId, $permId);

        $this->am()->addDynamicRule($permId, 'access_test_rule_deny', 'always false');
        $this->am()->removeDynamicRule($permId);

        // After removal, static check alone decides — user has the permission
        self::assertTrue($this->am()->checkAccess(1, 'order.delete'));
    }

    // =========================================================================
    // Analytics
    // =========================================================================

    public function testCompareUsersAccess_returnsCorrectDiff(): void
    {
        $roleA  = $this->seedRole('A', 'role_a');
        $roleB  = $this->seedRole('B', 'role_b');
        $permA  = $this->seedPermission('perm.a');
        $permB  = $this->seedPermission('perm.b');
        $permC  = $this->seedPermission('perm.c');

        $this->seedUserRole(1, $roleA);
        $this->seedUserRole(2, $roleB);
        $this->seedRolePermission($roleA, $permA);
        $this->seedRolePermission($roleA, $permC);
        $this->seedRolePermission($roleB, $permB);
        $this->seedRolePermission($roleB, $permC);

        $diff = $this->am()->compareUsersAccess(1, 2);

        self::assertContains('perm.a', $diff['only_user1']);
        self::assertContains('perm.b', $diff['only_user2']);
        self::assertContains('perm.c', $diff['common']);
        self::assertGreaterThan(0, $diff['similarity_percent']);
    }

    // =========================================================================
    // Multi-tenant helpers
    // =========================================================================

    public function testGetRolesByCompany_filtersCorrectly(): void
    {
        $this->seedRole('Company1 Admin', 'admin', companyId: 1);
        $this->seedRole('Company2 Admin', 'admin', companyId: 2);

        $roles = $this->am()->getRolesByCompany(1);

        self::assertCount(1, $roles);
        self::assertSame('Company1 Admin', $roles[0]['name']);
    }

    public function testGetRoleByCompanyWithCode_findsCorrectRole(): void
    {
        $this->seedRole('Company1 Admin', 'admin', companyId: 1);
        $this->seedRole('Company2 Admin', 'admin', companyId: 2);

        $role = $this->am()->getRoleByCompanyWithCode(2, 'admin');

        self::assertNotNull($role);
        self::assertSame('Company2 Admin', $role['name']);
    }

    // =========================================================================
    // Configurable cache TTLs
    // =========================================================================

    public function testCacheDurationProperties_canBeOverridden(): void
    {
        $am = new AccessManager([
            'db'                   => 'db',
            'cache'                => 'cache',
            'enableAuditLog'       => false,
            'cacheDurationShort'   => 60,
            'cacheDurationMedium'  => 120,
            'cacheDurationLong'    => 300,
            'cacheDurationVeryLong'=> 600,
        ]);

        self::assertSame(60,  $am->cacheDurationShort);
        self::assertSame(120, $am->cacheDurationMedium);
        self::assertSame(300, $am->cacheDurationLong);
        self::assertSame(600, $am->cacheDurationVeryLong);
    }

    public function testCacheDurationDefaults_matchConstants(): void
    {
        $am = new AccessManager(['db' => 'db', 'enableAuditLog' => false]);

        self::assertSame(AccessManager::CACHE_DURATION_SHORT,     $am->cacheDurationShort);
        self::assertSame(AccessManager::CACHE_DURATION_MEDIUM,    $am->cacheDurationMedium);
        self::assertSame(AccessManager::CACHE_DURATION_LONG,      $am->cacheDurationLong);
        self::assertSame(AccessManager::CACHE_DURATION_VERY_LONG, $am->cacheDurationVeryLong);
    }
}

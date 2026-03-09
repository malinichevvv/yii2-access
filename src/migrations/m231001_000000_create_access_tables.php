<?php

use yii\db\Migration;

/**
 * Creates the core access-control tables.
 *
 * Tables created:
 *   - access_permission_groups  — logical permission categories
 *   - access_permissions        — individual permission codes
 *   - access_roles              — role definitions (with optional company scope)
 *   - access_role_permissions   — role ↔ permission pivot
 *   - access_role_includes      — role inheritance (parent ← child)
 *   - access_user_roles         — user ↔ role pivot
 *   - access_dynamic_rules      — callable-based contextual rules per permission
 *
 * To run this migration:
 *
 * ```bash
 * php yii migrate --migrationPath=@vendor/malinichevvv/yii2-access/src/migrations
 * ```
 *
 * Or add the path to your `migrate` controller map in `console/config/main.php`:
 *
 * ```php
 * 'controllerMap' => [
 *     'migrate' => [
 *         'class' => 'yii\console\controllers\MigrateController',
 *         'migrationPath' => [
 *             '@app/migrations',
 *             '@vendor/malinichevvv/yii2-access/src/migrations',
 *         ],
 *     ],
 * ],
 * ```
 */
class m231001_000000_create_access_tables extends Migration
{
    public function safeUp(): void
    {
        $tableOptions = $this->isMysql()
            ? 'CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci ENGINE=InnoDB'
            : null;

        // ------------------------------------------------------------------
        // 1. access_permission_groups
        // ------------------------------------------------------------------
        $this->createTable('{{%access_permission_groups}}', [
            'id'          => $this->primaryKey(),
            'name'        => $this->string(128)->notNull(),
            'module'      => $this->string(128)->notNull(),
            'description' => $this->text()->defaultValue(null),
            'created_at'  => $this->dateTime()->notNull(),
        ], $tableOptions);

        $this->createIndex('idx_apg_module', '{{%access_permission_groups}}', 'module');
        $this->createIndex('uidx_apg_name_module', '{{%access_permission_groups}}', ['name', 'module'], true);

        // ------------------------------------------------------------------
        // 2. access_permissions
        // ------------------------------------------------------------------
        $this->createTable('{{%access_permissions}}', [
            'id'          => $this->primaryKey(),
            'code'        => $this->string(128)->notNull()->unique(),
            'description' => $this->text()->defaultValue(null),
            'group_id'    => $this->integer()->defaultValue(null),
            'created_at'  => $this->dateTime()->notNull(),
        ], $tableOptions);

        $this->createIndex('idx_ap_group', '{{%access_permissions}}', 'group_id');

        $this->addForeignKey(
            'fk_ap_group',
            '{{%access_permissions}}', 'group_id',
            '{{%access_permission_groups}}', 'id',
            'SET NULL', 'CASCADE'
        );

        // ------------------------------------------------------------------
        // 3. access_roles
        // ------------------------------------------------------------------
        $this->createTable('{{%access_roles}}', [
            'id'          => $this->primaryKey(),
            'name'        => $this->string(128)->notNull(),
            'code'        => $this->string(128)->notNull(),
            'description' => $this->text()->defaultValue(null),
            'is_system'   => $this->tinyInteger(1)->notNull()->defaultValue(0),
            'is_default'  => $this->tinyInteger(1)->notNull()->defaultValue(0),
            // Nullable: used when multiTenant = true
            'company_id'  => $this->integer()->defaultValue(null),
            'created_by'  => $this->integer()->defaultValue(null),
            'updated_by'  => $this->integer()->defaultValue(null),
            'created_at'  => $this->dateTime()->notNull(),
            'updated_at'  => $this->dateTime()->notNull(),
        ], $tableOptions);

        // Unique code per (company_id) — null-safe: the DB allows multiple nulls
        // so we use a partial unique index for non-null company_id, and a separate
        // simple unique index for global roles (company_id IS NULL).
        $this->createIndex('idx_ar_company', '{{%access_roles}}', 'company_id');
        $this->createIndex('idx_ar_is_system', '{{%access_roles}}', 'is_system');

        if ($this->isMysql()) {
            // Composite unique — MySQL treats NULL as distinct so this is safe.
            $this->createIndex('uidx_ar_code_company', '{{%access_roles}}', ['code', 'company_id'], true);
        } else {
            // PostgreSQL: use a partial index per NULL scenario
            $this->execute(
                'CREATE UNIQUE INDEX uidx_ar_code_null ON {{%access_roles}} (code) WHERE company_id IS NULL'
            );
            $this->execute(
                'CREATE UNIQUE INDEX uidx_ar_code_company ON {{%access_roles}} (code, company_id) WHERE company_id IS NOT NULL'
            );
        }

        // ------------------------------------------------------------------
        // 4. access_role_permissions
        // ------------------------------------------------------------------
        $this->createTable('{{%access_role_permissions}}', [
            'role_id'       => $this->integer()->notNull(),
            'permission_id' => $this->integer()->notNull(),
            'created_at'    => $this->dateTime()->notNull(),
            'PRIMARY KEY ([[role_id]], [[permission_id]])',
        ], $tableOptions);

        $this->createIndex('idx_arp_permission', '{{%access_role_permissions}}', 'permission_id');

        $this->addForeignKey(
            'fk_arp_role',
            '{{%access_role_permissions}}', 'role_id',
            '{{%access_roles}}', 'id',
            'CASCADE', 'CASCADE'
        );
        $this->addForeignKey(
            'fk_arp_permission',
            '{{%access_role_permissions}}', 'permission_id',
            '{{%access_permissions}}', 'id',
            'CASCADE', 'CASCADE'
        );

        // ------------------------------------------------------------------
        // 5. access_role_includes  (parent → child inheritance)
        // ------------------------------------------------------------------
        $this->createTable('{{%access_role_includes}}', [
            'parent_role_id' => $this->integer()->notNull(),
            'child_role_id'  => $this->integer()->notNull(),
            'created_at'     => $this->dateTime()->notNull(),
            'PRIMARY KEY ([[parent_role_id]], [[child_role_id]])',
        ], $tableOptions);

        $this->createIndex('idx_ari_child', '{{%access_role_includes}}', 'child_role_id');

        $this->addForeignKey(
            'fk_ari_parent',
            '{{%access_role_includes}}', 'parent_role_id',
            '{{%access_roles}}', 'id',
            'CASCADE', 'CASCADE'
        );
        $this->addForeignKey(
            'fk_ari_child',
            '{{%access_role_includes}}', 'child_role_id',
            '{{%access_roles}}', 'id',
            'CASCADE', 'CASCADE'
        );

        // ------------------------------------------------------------------
        // 6. access_user_roles
        // ------------------------------------------------------------------
        $this->createTable('{{%access_user_roles}}', [
            'user_id'    => $this->integer()->notNull(),
            'role_id'    => $this->integer()->notNull(),
            'created_at' => $this->dateTime()->notNull(),
            'PRIMARY KEY ([[user_id]], [[role_id]])',
        ], $tableOptions);

        $this->createIndex('idx_aur_role', '{{%access_user_roles}}', 'role_id');

        $this->addForeignKey(
            'fk_aur_role',
            '{{%access_user_roles}}', 'role_id',
            '{{%access_roles}}', 'id',
            'CASCADE', 'CASCADE'
        );

        // ------------------------------------------------------------------
        // 7. access_dynamic_rules
        // ------------------------------------------------------------------
        $this->createTable('{{%access_dynamic_rules}}', [
            'id'            => $this->primaryKey(),
            'permission_id' => $this->integer()->notNull()->unique(),
            'callback'      => $this->string(512)->notNull(),
            'description'   => $this->text()->defaultValue(null),
            'created_at'    => $this->dateTime()->notNull(),
            'updated_at'    => $this->dateTime()->notNull(),
        ], $tableOptions);

        $this->addForeignKey(
            'fk_adr_permission',
            '{{%access_dynamic_rules}}', 'permission_id',
            '{{%access_permissions}}', 'id',
            'CASCADE', 'CASCADE'
        );
    }

    public function safeDown(): void
    {
        $this->dropTable('{{%access_dynamic_rules}}');
        $this->dropTable('{{%access_user_roles}}');
        $this->dropTable('{{%access_role_includes}}');
        $this->dropTable('{{%access_role_permissions}}');
        $this->dropTable('{{%access_roles}}');
        $this->dropTable('{{%access_permissions}}');
        $this->dropTable('{{%access_permission_groups}}');
    }

    private function isMysql(): bool
    {
        return str_starts_with($this->db->driverName, 'mysql');
    }
}

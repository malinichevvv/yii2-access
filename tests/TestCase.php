<?php

declare(strict_types=1);

namespace malinichevvv\access\tests;

use malinichevvv\access\AccessManager;
use PHPUnit\Framework\TestCase as BaseTestCase;
use Yii;
use yii\db\Connection;

/**
 * Base test case.
 *
 * Uses a MySQL database (carfly_test on 127.0.0.1:3307).
 *
 * Isolation strategy:
 *  - Schema is created ONCE before the first test in a class (setUpBeforeClass).
 *  - Each test TRUNCATEs all tables so it starts with an empty dataset.
 *  - Schema is dropped ONCE after the last test in a class (tearDownAfterClass).
 *
 * This avoids the InnoDB metadata-lock issues caused by DROP+CREATE on every test.
 */
abstract class TestCase extends BaseTestCase
{
    // -------------------------------------------------------------------------
    // Class-level lifecycle (schema created/dropped once per test class)
    // -------------------------------------------------------------------------

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        static::bootApplication();
        static::ensureSchema();
    }

    public static function tearDownAfterClass(): void
    {
        static::dropSchemaStatic();
        static::destroyApplicationStatic();
        parent::tearDownAfterClass();
    }

    // -------------------------------------------------------------------------
    // Per-test lifecycle (truncate + fresh app component instance)
    // -------------------------------------------------------------------------

    protected function setUp(): void
    {
        parent::setUp();
        // Re-boot so each test gets a clean AccessManager (empty request cache,
        // no stale event listeners attached to the previous test's component).
        static::destroyApplicationStatic();
        static::bootApplication();
        $this->truncateTables();
    }

    protected function tearDown(): void
    {
        parent::tearDown();
    }

    // -------------------------------------------------------------------------
    // Application bootstrap
    // -------------------------------------------------------------------------

    private static function bootApplication(): void
    {
        new \yii\console\Application([
            'id'       => 'test-app',
            'basePath' => dirname(__DIR__),
            'components' => [
                'db' => [
                    'class'    => Connection::class,
                    'dsn'      => 'mysql:host=127.0.0.1;port=3307;dbname=yii2_access_test;charset=utf8mb4',
                    'username' => 'carfly',
                    'password' => 'carfly',
                ],
                'cache' => [
                    'class' => \yii\caching\ArrayCache::class,
                ],
                'access' => [
                    'class'          => AccessManager::class,
                    'enableAuditLog' => false,
                ],
                'i18n' => [
                    'translations' => [
                        'access' => [
                            'class'          => \yii\i18n\PhpMessageSource::class,
                            'sourceLanguage' => 'en',
                            'basePath'       => dirname(__DIR__) . '/src/messages',
                        ],
                    ],
                ],
            ],
        ]);
    }

    private static function destroyApplicationStatic(): void
    {
        if (Yii::$app !== null) {
            if (Yii::$app->has('db')) {
                Yii::$app->db->close();
            }
            Yii::$app = null;
        }
    }

    // -------------------------------------------------------------------------
    // Schema (created/dropped once per class)
    // -------------------------------------------------------------------------

    private static function ensureSchema(): void
    {
        $db = Yii::$app->db;

        $db->createCommand('SET FOREIGN_KEY_CHECKS = 0')->execute();

        $db->createCommand('CREATE TABLE IF NOT EXISTS access_permission_groups (
            id          INT UNSIGNED     NOT NULL AUTO_INCREMENT PRIMARY KEY,
            name        VARCHAR(255)     NOT NULL,
            module      VARCHAR(100)     NOT NULL,
            description TEXT,
            created_at  DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4')->execute();

        $db->createCommand('CREATE TABLE IF NOT EXISTS access_permissions (
            id          INT UNSIGNED     NOT NULL AUTO_INCREMENT PRIMARY KEY,
            code        VARCHAR(255)     NOT NULL,
            description TEXT,
            group_id    INT UNSIGNED     DEFAULT NULL,
            created_at  DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE KEY uq_code (code),
            CONSTRAINT fk_perm_group FOREIGN KEY (group_id)
                REFERENCES access_permission_groups(id) ON DELETE SET NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4')->execute();

        $db->createCommand('CREATE TABLE IF NOT EXISTS access_roles (
            id          INT UNSIGNED     NOT NULL AUTO_INCREMENT PRIMARY KEY,
            name        VARCHAR(255)     NOT NULL,
            code        VARCHAR(100)     NOT NULL,
            description TEXT,
            is_system   TINYINT(1)       NOT NULL DEFAULT 0,
            is_default  TINYINT(1)       NOT NULL DEFAULT 0,
            company_id  INT UNSIGNED     DEFAULT NULL,
            created_by  INT UNSIGNED     DEFAULT NULL,
            updated_by  INT UNSIGNED     DEFAULT NULL,
            created_at  DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at  DATETIME         NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4')->execute();

        $db->createCommand('CREATE TABLE IF NOT EXISTS access_role_permissions (
            role_id       INT UNSIGNED NOT NULL,
            permission_id INT UNSIGNED NOT NULL,
            created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (role_id, permission_id),
            CONSTRAINT fk_rp_role FOREIGN KEY (role_id)
                REFERENCES access_roles(id) ON DELETE CASCADE,
            CONSTRAINT fk_rp_perm FOREIGN KEY (permission_id)
                REFERENCES access_permissions(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4')->execute();

        $db->createCommand('CREATE TABLE IF NOT EXISTS access_role_includes (
            parent_role_id INT UNSIGNED NOT NULL,
            child_role_id  INT UNSIGNED NOT NULL,
            created_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (parent_role_id, child_role_id),
            CONSTRAINT fk_ri_parent FOREIGN KEY (parent_role_id)
                REFERENCES access_roles(id) ON DELETE CASCADE,
            CONSTRAINT fk_ri_child FOREIGN KEY (child_role_id)
                REFERENCES access_roles(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4')->execute();

        $db->createCommand('CREATE TABLE IF NOT EXISTS access_user_roles (
            user_id    INT UNSIGNED NOT NULL,
            role_id    INT UNSIGNED NOT NULL,
            created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (user_id, role_id),
            CONSTRAINT fk_ur_role FOREIGN KEY (role_id)
                REFERENCES access_roles(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4')->execute();

        $db->createCommand('CREATE TABLE IF NOT EXISTS access_dynamic_rules (
            id            INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            permission_id INT UNSIGNED NOT NULL,
            callback      TEXT         NOT NULL,
            description   TEXT,
            created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY uq_dr_perm (permission_id),
            CONSTRAINT fk_dr_perm FOREIGN KEY (permission_id)
                REFERENCES access_permissions(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4')->execute();

        $db->createCommand('CREATE TABLE IF NOT EXISTS access_audit_log (
            id         INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            user_id    INT UNSIGNED DEFAULT NULL,
            action     VARCHAR(100) NOT NULL,
            entity_id  INT UNSIGNED NOT NULL,
            related_id INT UNSIGNED DEFAULT NULL,
            ip_address VARCHAR(45)  DEFAULT NULL,
            user_agent TEXT         DEFAULT NULL,
            created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4')->execute();

        $db->createCommand('SET FOREIGN_KEY_CHECKS = 1')->execute();
    }

    private static function dropSchemaStatic(): void
    {
        if (Yii::$app === null) {
            return;
        }
        try {
            $db = Yii::$app->db;
            $db->createCommand('SET FOREIGN_KEY_CHECKS = 0')->execute();
            foreach ([
                'access_audit_log',
                'access_dynamic_rules',
                'access_user_roles',
                'access_role_includes',
                'access_role_permissions',
                'access_roles',
                'access_permissions',
                'access_permission_groups',
            ] as $table) {
                $db->createCommand("DROP TABLE IF EXISTS `{$table}`")->execute();
            }
            $db->createCommand('SET FOREIGN_KEY_CHECKS = 1')->execute();
        } catch (\Throwable) {
            // best-effort
        }
    }

    private function truncateTables(): void
    {
        $db = Yii::$app->db;
        $db->createCommand('SET FOREIGN_KEY_CHECKS = 0')->execute();
        foreach ([
            'access_audit_log',
            'access_dynamic_rules',
            'access_user_roles',
            'access_role_includes',
            'access_role_permissions',
            'access_roles',
            'access_permissions',
            'access_permission_groups',
        ] as $table) {
            $db->createCommand("TRUNCATE TABLE `{$table}`")->execute();
        }
        $db->createCommand('SET FOREIGN_KEY_CHECKS = 1')->execute();
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    protected function am(): AccessManager
    {
        return Yii::$app->access;
    }

    protected function db(): Connection
    {
        return Yii::$app->db;
    }

    /** Inserts a role row directly and returns its ID. */
    protected function seedRole(
        string $name,
        string $code,
        bool   $isSystem = false,
        bool   $isDefault = false,
        ?int   $companyId = null,
    ): int {
        $this->db()->createCommand()->insert('access_roles', [
            'name'       => $name,
            'code'       => $code,
            'is_system'  => $isSystem  ? 1 : 0,
            'is_default' => $isDefault ? 1 : 0,
            'company_id' => $companyId,
            'created_at' => date('Y-m-d H:i:s'),
            'updated_at' => date('Y-m-d H:i:s'),
        ])->execute();

        return (int) $this->db()->getLastInsertID();
    }

    /** Inserts a permission row directly and returns its ID. */
    protected function seedPermission(string $code, string $description = '', ?int $groupId = null): int
    {
        $this->db()->createCommand()->insert('access_permissions', [
            'code'        => $code,
            'description' => $description,
            'group_id'    => $groupId,
            'created_at'  => date('Y-m-d H:i:s'),
        ])->execute();

        return (int) $this->db()->getLastInsertID();
    }

    /** Assigns a role to a user directly. */
    protected function seedUserRole(int $userId, int $roleId): void
    {
        $this->db()->createCommand()->insert('access_user_roles', [
            'user_id'    => $userId,
            'role_id'    => $roleId,
            'created_at' => date('Y-m-d H:i:s'),
        ])->execute();
    }

    /** Links a permission to a role directly. */
    protected function seedRolePermission(int $roleId, int $permissionId): void
    {
        $this->db()->createCommand()->insert('access_role_permissions', [
            'role_id'       => $roleId,
            'permission_id' => $permissionId,
            'created_at'    => date('Y-m-d H:i:s'),
        ])->execute();
    }

    /** Creates a parent→child role inheritance link directly. */
    protected function seedRoleIncludes(int $parentId, int $childId): void
    {
        $this->db()->createCommand()->insert('access_role_includes', [
            'parent_role_id' => $parentId,
            'child_role_id'  => $childId,
            'created_at'     => date('Y-m-d H:i:s'),
        ])->execute();
    }
}

<?php

use yii\db\Migration;

/**
 * Creates the `access_audit_log` table.
 *
 * Stores an immutable, append-only record of every access-changing operation
 * performed through the {@see \malinichevvv\access\AccessManager} component.
 *
 * The table intentionally has **no foreign keys** to `users` so that the log
 * remains intact even after a user record is deleted.
 *
 * Separate migration so projects that don't need the audit log can skip it.
 */
class m231001_000001_create_access_audit_log extends Migration
{
    public function safeUp(): void
    {
        $tableOptions = str_starts_with($this->db->driverName, 'mysql')
            ? 'CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci ENGINE=InnoDB'
            : null;

        $this->createTable('{{%access_audit_log}}', [
            'id'         => $this->bigPrimaryKey(),
            // Intentionally no FK — log must survive user deletion.
            'user_id'    => $this->integer()->defaultValue(null),
            'action'     => $this->string(64)->notNull(),
            'entity_id'  => $this->integer()->notNull(),
            'related_id' => $this->integer()->defaultValue(null),
            'ip_address' => $this->string(45)->defaultValue(null),
            'user_agent' => $this->string(512)->defaultValue(null),
            'created_at' => $this->dateTime()->notNull(),
        ], $tableOptions);

        $this->createIndex('idx_aal_user_id',    '{{%access_audit_log}}', 'user_id');
        $this->createIndex('idx_aal_action',     '{{%access_audit_log}}', 'action');
        $this->createIndex('idx_aal_entity_id',  '{{%access_audit_log}}', 'entity_id');
        $this->createIndex('idx_aal_created_at', '{{%access_audit_log}}', 'created_at');
    }

    public function safeDown(): void
    {
        $this->dropTable('{{%access_audit_log}}');
    }
}

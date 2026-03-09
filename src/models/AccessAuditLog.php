<?php

namespace malinichevvv\access\models;

use yii\db\ActiveRecord;
use yii\db\Expression;

/**
 * AccessAuditLog — immutable log of every access-changing operation.
 *
 * Rows are written automatically by {@see \malinichevvv\access\AccessManager}
 * when `$enableAuditLog = true`. Records are never updated or deleted by
 * the library — treat this table as an append-only audit trail.
 *
 * @property int         $id
 * @property int|null    $user_id     ID of the user who performed the action.
 * @property string      $action      One of: role_assigned, role_revoked, role_created,
 *                                    role_updated, role_deleted, role_inheritance_added,
 *                                    role_inheritance_removed, permission_created,
 *                                    permission_updated, permission_deleted,
 *                                    permission_added_to_role, permission_removed_from_role.
 * @property int         $entity_id   Primary subject ID (role ID, permission ID, …).
 * @property int|null    $related_id  Secondary subject ID (e.g. the permission ID when assigning to a role).
 * @property string|null $ip_address
 * @property string|null $user_agent
 * @property string      $created_at
 */
class AccessAuditLog extends ActiveRecord
{
    // Known action constants for type-safe referencing.
    public const ACTION_ROLE_ASSIGNED               = 'role_assigned';
    public const ACTION_ROLE_REVOKED                = 'role_revoked';
    public const ACTION_ROLE_CREATED                = 'role_created';
    public const ACTION_ROLE_UPDATED                = 'role_updated';
    public const ACTION_ROLE_DELETED                = 'role_deleted';
    public const ACTION_ROLE_INHERITANCE_ADDED      = 'role_inheritance_added';
    public const ACTION_ROLE_INHERITANCE_REMOVED    = 'role_inheritance_removed';
    public const ACTION_PERMISSION_CREATED          = 'permission_created';
    public const ACTION_PERMISSION_UPDATED          = 'permission_updated';
    public const ACTION_PERMISSION_DELETED          = 'permission_deleted';
    public const ACTION_PERMISSION_ADDED_TO_ROLE    = 'permission_added_to_role';
    public const ACTION_PERMISSION_REMOVED_FROM_ROLE = 'permission_removed_from_role';

    public static function tableName(): string
    {
        return '{{%access_audit_log}}';
    }

    /** Audit log rows are never updated. */
    public function rules(): array
    {
        return [
            [['action', 'entity_id'], 'required'],
            ['action', 'string', 'max' => 64],
            [['user_id', 'entity_id', 'related_id'], 'integer'],
            ['ip_address', 'string', 'max' => 45],
            ['user_agent', 'string', 'max' => 512],
        ];
    }

    public function attributeLabels(): array
    {
        return [
            'id'         => 'ID',
            'user_id'    => 'Performed By',
            'action'     => 'Action',
            'entity_id'  => 'Entity ID',
            'related_id' => 'Related ID',
            'ip_address' => 'IP Address',
            'user_agent' => 'User Agent',
            'created_at' => 'Date',
        ];
    }
}

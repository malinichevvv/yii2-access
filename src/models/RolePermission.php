<?php

namespace malinichevvv\access\models;

use yii\behaviors\TimestampBehavior;
use yii\db\ActiveRecord;
use yii\db\Expression;

/**
 * RolePermission — pivot table linking roles to permissions.
 *
 * @property int    $role_id
 * @property int    $permission_id
 * @property string $created_at
 *
 * @property Role       $role
 * @property Permission $permission
 */
class RolePermission extends ActiveRecord
{
    public static function tableName(): string
    {
        return '{{%access_role_permissions}}';
    }

    public function behaviors(): array
    {
        return [
            [
                'class'              => TimestampBehavior::class,
                'value'              => new Expression('NOW()'),
                'createdAtAttribute' => 'created_at',
                'updatedAtAttribute' => false,
            ],
        ];
    }

    public function rules(): array
    {
        return [
            [['role_id', 'permission_id'], 'required'],
            [['role_id', 'permission_id'], 'integer'],
            [['role_id', 'permission_id'], 'unique', 'targetAttribute' => ['role_id', 'permission_id']],
            ['role_id',       'exist', 'targetClass' => Role::class,       'targetAttribute' => ['role_id' => 'id']],
            ['permission_id', 'exist', 'targetClass' => Permission::class, 'targetAttribute' => ['permission_id' => 'id']],
        ];
    }

    public function getRole(): \yii\db\ActiveQuery
    {
        return $this->hasOne(Role::class, ['id' => 'role_id']);
    }

    public function getPermission(): \yii\db\ActiveQuery
    {
        return $this->hasOne(Permission::class, ['id' => 'permission_id']);
    }
}

<?php

namespace malinichevvv\access\models;

use Yii;
use yii\behaviors\BlameableBehavior;
use yii\behaviors\TimestampBehavior;
use yii\db\ActiveRecord;
use yii\db\Expression;
use malinichevvv\access\AccessManager;

/**
 * Role ActiveRecord model.
 *
 * @property int         $id
 * @property string      $name
 * @property string      $code         Unique machine-readable code within company scope.
 * @property string      $description
 * @property int         $is_system    System roles cannot be deleted.
 * @property int         $is_default   Automatically assigned to new users.
 * @property int|null    $company_id   Multi-tenant scope (nullable).
 * @property int|null    $created_by
 * @property int|null    $updated_by
 * @property string      $created_at
 * @property string      $updated_at
 *
 * @property Permission[]   $permissions
 * @property Role[]         $parentRoles
 * @property Role[]         $childRoles
 */
class Role extends ActiveRecord
{
    public static function tableName(): string
    {
        return '{{%access_roles}}';
    }

    public function behaviors(): array
    {
        return [
            [
                'class'              => TimestampBehavior::class,
                'value'              => new Expression('NOW()'),
                'createdAtAttribute' => 'created_at',
                'updatedAtAttribute' => 'updated_at',
            ],
            [
                'class'              => BlameableBehavior::class,
                'createdByAttribute' => 'created_by',
                'updatedByAttribute' => 'updated_by',
            ],
        ];
    }

    public function rules(): array
    {
        return [
            [['name', 'code'], 'required'],
            [['name', 'code'], 'string', 'max' => 128],
            ['description', 'string'],
            [['is_system', 'is_default'], 'boolean'],
            ['company_id', 'integer'],
            ['code', 'unique', 'targetAttribute' => ['code', 'company_id'], 'message' => 'This code is already taken.'],
        ];
    }

    public function attributeLabels(): array
    {
        return [
            'id'          => 'ID',
            'name'        => 'Name',
            'code'        => 'Code',
            'description' => 'Description',
            'is_system'   => 'System Role',
            'is_default'  => 'Default Role',
            'company_id'  => 'Company',
            'created_by'  => 'Created By',
            'updated_by'  => 'Updated By',
            'created_at'  => 'Created At',
            'updated_at'  => 'Updated At',
        ];
    }

    // -------------------------------------------------------------------------
    // Relations
    // -------------------------------------------------------------------------

    public function getPermissions(): \yii\db\ActiveQuery
    {
        return $this->hasMany(Permission::class, ['id' => 'permission_id'])
            ->viaTable('{{%access_role_permissions}}', ['role_id' => 'id']);
    }

    public function getRolePermissions(): \yii\db\ActiveQuery
    {
        return $this->hasMany(RolePermission::class, ['role_id' => 'id']);
    }

    public function getUserRoles(): \yii\db\ActiveQuery
    {
        return $this->hasMany(UserRole::class, ['role_id' => 'id']);
    }

    /** Roles that this role inherits from (parents). */
    public function getParentRoles(): \yii\db\ActiveQuery
    {
        return $this->hasMany(Role::class, ['id' => 'parent_role_id'])
            ->viaTable('{{%access_role_includes}}', ['child_role_id' => 'id']);
    }

    /** Roles that inherit from this role (children). */
    public function getChildRoles(): \yii\db\ActiveQuery
    {
        return $this->hasMany(Role::class, ['id' => 'child_role_id'])
            ->viaTable('{{%access_role_includes}}', ['parent_role_id' => 'id']);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    public function getIsSystemRole(): bool
    {
        return (bool) $this->is_system;
    }

    public function getIsDefaultRole(): bool
    {
        return (bool) $this->is_default;
    }
}

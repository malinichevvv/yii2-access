<?php

namespace malinichevvv\access\models;

use yii\behaviors\TimestampBehavior;
use yii\db\ActiveRecord;
use yii\db\Expression;

/**
 * Permission ActiveRecord model.
 *
 * @property int         $id
 * @property string      $code         Unique dot-notation code, e.g. `order.create`.
 * @property string      $description  Human-readable description.
 * @property int|null    $group_id     FK to `access_permission_groups`.
 * @property string      $created_at
 *
 * @property PermissionGroup|null $group
 * @property Role[]               $roles
 * @property DynamicRule|null     $dynamicRule
 */
class Permission extends ActiveRecord
{
    public static function tableName(): string
    {
        return '{{%access_permissions}}';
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
            ['code', 'required'],
            ['code', 'string', 'max' => 128],
            ['code', 'unique'],
            ['code', 'match', 'pattern' => '/^[\w.]+$/', 'message' => 'Code may only contain word characters and dots.'],
            ['description', 'string'],
            ['group_id', 'integer'],
            ['group_id', 'exist', 'skipOnError' => true, 'targetClass' => PermissionGroup::class, 'targetAttribute' => ['group_id' => 'id']],
        ];
    }

    public function attributeLabels(): array
    {
        return [
            'id'          => 'ID',
            'code'        => 'Code',
            'description' => 'Description',
            'group_id'    => 'Group',
            'created_at'  => 'Created At',
        ];
    }

    // -------------------------------------------------------------------------
    // Relations
    // -------------------------------------------------------------------------

    public function getGroup(): \yii\db\ActiveQuery
    {
        return $this->hasOne(PermissionGroup::class, ['id' => 'group_id']);
    }

    public function getRoles(): \yii\db\ActiveQuery
    {
        return $this->hasMany(Role::class, ['id' => 'role_id'])
            ->viaTable('{{%access_role_permissions}}', ['permission_id' => 'id']);
    }

    public function getDynamicRule(): \yii\db\ActiveQuery
    {
        return $this->hasOne(DynamicRule::class, ['permission_id' => 'id']);
    }
}

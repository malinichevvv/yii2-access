<?php

namespace malinichevvv\access\models;

use yii\behaviors\TimestampBehavior;
use yii\db\ActiveRecord;
use yii\db\Expression;

/**
 * PermissionGroup ActiveRecord model.
 *
 * Groups permissions by module for logical organisation and UI display.
 *
 * @property int    $id
 * @property string $name
 * @property string $module       Module name, e.g. `warehouse`, `crm`.
 * @property string $description
 * @property string $created_at
 *
 * @property Permission[] $permissions
 */
class PermissionGroup extends ActiveRecord
{
    public static function tableName(): string
    {
        return '{{%access_permission_groups}}';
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
            [['name', 'module'], 'required'],
            [['name', 'module'], 'string', 'max' => 128],
            ['description', 'string'],
            ['name', 'unique', 'targetAttribute' => ['name', 'module']],
        ];
    }

    public function attributeLabels(): array
    {
        return [
            'id'          => 'ID',
            'name'        => 'Name',
            'module'      => 'Module',
            'description' => 'Description',
            'created_at'  => 'Created At',
        ];
    }

    // -------------------------------------------------------------------------
    // Relations
    // -------------------------------------------------------------------------

    public function getPermissions(): \yii\db\ActiveQuery
    {
        return $this->hasMany(Permission::class, ['group_id' => 'id']);
    }
}

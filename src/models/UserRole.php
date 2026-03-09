<?php

namespace malinichevvv\access\models;

use yii\behaviors\TimestampBehavior;
use yii\db\ActiveRecord;
use yii\db\Expression;

/**
 * UserRole — pivot table linking users to roles.
 *
 * @property int    $user_id
 * @property int    $role_id
 * @property string $created_at
 *
 * @property Role $role
 */
class UserRole extends ActiveRecord
{
    public static function tableName(): string
    {
        return '{{%access_user_roles}}';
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
            [['user_id', 'role_id'], 'required'],
            [['user_id', 'role_id'], 'integer'],
            [['user_id', 'role_id'], 'unique', 'targetAttribute' => ['user_id', 'role_id']],
            ['role_id', 'exist', 'targetClass' => Role::class, 'targetAttribute' => ['role_id' => 'id']],
        ];
    }

    public function getRole(): \yii\db\ActiveQuery
    {
        return $this->hasOne(Role::class, ['id' => 'role_id']);
    }
}

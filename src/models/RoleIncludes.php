<?php

namespace malinichevvv\access\models;

use yii\behaviors\TimestampBehavior;
use yii\db\ActiveRecord;
use yii\db\Expression;

/**
 * RoleIncludes — role inheritance links.
 *
 * A row `(parent_role_id=A, child_role_id=B)` means role **B inherits from A**,
 * i.e. all permissions of A are transitively available to B's users.
 *
 * @property int    $parent_role_id
 * @property int    $child_role_id
 * @property string $created_at
 *
 * @property Role $parentRole
 * @property Role $childRole
 */
class RoleIncludes extends ActiveRecord
{
    public static function tableName(): string
    {
        return '{{%access_role_includes}}';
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
            [['parent_role_id', 'child_role_id'], 'required'],
            [['parent_role_id', 'child_role_id'], 'integer'],
            [['parent_role_id', 'child_role_id'], 'unique', 'targetAttribute' => ['parent_role_id', 'child_role_id']],
            ['parent_role_id', 'exist', 'targetClass' => Role::class, 'targetAttribute' => ['parent_role_id' => 'id']],
            ['child_role_id',  'exist', 'targetClass' => Role::class, 'targetAttribute' => ['child_role_id'  => 'id']],
            ['parent_role_id', 'compare', 'compareAttribute' => 'child_role_id', 'operator' => '!=', 'message' => 'A role cannot inherit from itself.'],
        ];
    }

    public function getParentRole(): \yii\db\ActiveQuery
    {
        return $this->hasOne(Role::class, ['id' => 'parent_role_id']);
    }

    public function getChildRole(): \yii\db\ActiveQuery
    {
        return $this->hasOne(Role::class, ['id' => 'child_role_id']);
    }
}

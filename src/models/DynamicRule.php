<?php

namespace malinichevvv\access\models;

use yii\behaviors\TimestampBehavior;
use yii\db\ActiveRecord;
use yii\db\Expression;

/**
 * DynamicRule — stores a callable that is evaluated after the static permission check.
 *
 * The `callback` must be a fully-qualified callable string (e.g. a static method),
 * e.g. `'App\Access\Rules\OwnerRule::check'`.
 *
 * The callable signature must be:
 * ```php
 * function (int $userId, ?array $params): bool
 * ```
 *
 * @property int    $id
 * @property int    $permission_id
 * @property string $callback      Fully-qualified callable string.
 * @property string $description
 * @property string $created_at
 * @property string $updated_at
 *
 * @property Permission $permission
 */
class DynamicRule extends ActiveRecord
{
    public static function tableName(): string
    {
        return '{{%access_dynamic_rules}}';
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
        ];
    }

    public function rules(): array
    {
        return [
            [['permission_id', 'callback'], 'required'],
            ['permission_id', 'integer'],
            ['permission_id', 'unique'],
            ['permission_id', 'exist', 'targetClass' => Permission::class, 'targetAttribute' => ['permission_id' => 'id']],
            ['callback', 'string', 'max' => 512],
            ['callback', function ($attribute) {
                if (!is_callable($this->$attribute)) {
                    $this->addError($attribute, 'The callback must be a valid callable string.');
                }
            }],
            ['description', 'string'],
        ];
    }

    public function attributeLabels(): array
    {
        return [
            'id'            => 'ID',
            'permission_id' => 'Permission',
            'callback'      => 'Callback',
            'description'   => 'Description',
            'created_at'    => 'Created At',
            'updated_at'    => 'Updated At',
        ];
    }

    public function getPermission(): \yii\db\ActiveQuery
    {
        return $this->hasOne(Permission::class, ['id' => 'permission_id']);
    }
}

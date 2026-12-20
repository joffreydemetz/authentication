<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication\Connector;

use JDZ\Authentication\AuthenticationResult;
use JDZ\Authentication\AuthStatusEnum;
use JDZ\Database\Contract\DatabaseInterface;
use JDZ\Database\Database;
use JDZ\Database\Query\SelectQuery;

/**
 * Looks the user up in a table through jdz/database and verifies the password with
 * password_verify(); optionally refuses banned or unconfirmed accounts (after the password).
 */
class DatabaseConnector extends AbstractConnector
{
    protected string $name = 'database';

    protected DatabaseInterface $database;

    protected string $table = 'user';
    protected string $identifierColumn = 'email';
    protected string $passwordColumn = 'password';
    protected string $bannedColumn = 'banned';
    protected string $confirmedColumn = 'confirmed';

    /** Optional display columns (username, firstname, ...) — only selected when the table has them. */
    protected array $extraColumns = [];

    protected bool $checkBanned = false;
    protected bool $checkConfirmed = false;

    /**
     * @param array<string,mixed> $options table, identifierColumn, passwordColumn,
     *                                     bannedColumn, confirmedColumn, extraColumns,
     *                                     checkBanned, checkConfirmed; other keys are ignored
     */
    public function __construct(DatabaseInterface $database, array $options = [])
    {
        $this->database = $database;

        // the documented options only (`name` and `database` used to be overwritable),
        // the two checks cast to bool (1 was a TypeError); unknown keys are ignored
        foreach ($options as $key => $value) {
            if (in_array($key, ['table', 'identifierColumn', 'passwordColumn', 'bannedColumn', 'confirmedColumn'], true)) {
                $this->$key = (string) $value;
            } elseif ('extraColumns' === $key) {
                $this->extraColumns = (array) $value;
            } elseif ('checkBanned' === $key || 'checkConfirmed' === $key) {
                $this->$key = (bool) $value;
            }
        }
    }

    /**
     * Looks the identifier up, verifies the password, then (when enabled) the banned and
     * confirmed columns. The `id` column is read as the user id; the row's email, username,
     * firstname and lastname fill the result.
     *
     * @param array<string,mixed> $credentials
     */
    public function authenticate(array $credentials): AuthenticationResult
    {
        $identifier = $credentials['identifier'] ?? '';
        $password = $credentials['password'] ?? '';

        $user = $this->findUser($identifier);

        if ($user === null) {
            return $this->createUserNotFoundResult($password);
        }

        $hashedPassword = (string) ($user[$this->passwordColumn] ?? '');

        if (!$this->verifyPassword($password, $hashedPassword)) {
            return $this->createFailureResult(AuthStatusEnum::INVALID_PASSWORD);
        }

        if ($this->checkBanned && !empty($user[$this->bannedColumn])) {
            return $this->createFailureResult(AuthStatusEnum::USER_BANNED);
        }

        if ($this->checkConfirmed && empty($user[$this->confirmedColumn])) {
            return $this->createFailureResult(AuthStatusEnum::USER_NOT_CONFIRMED);
        }

        return $this->createSuccessResult(
            isset($user['id']) ? (int) $user['id'] : null,
            $user
        );
    }

    /**
     * The row of the user, or null: `id`, the identifier and password columns, the extra
     * columns and the enabled check columns.
     *
     * @return array<string,mixed>|null
     */
    protected function findUser(string $identifier): ?array
    {
        $columns = [
            'id',
            $this->identifierColumn,
            $this->passwordColumn,
            ...$this->extraColumns,
        ];

        if ($this->checkBanned) {
            $columns[] = $this->bannedColumn;
        }

        if ($this->checkConfirmed) {
            $columns[] = $this->confirmedColumn;
        }

        // the names come from the config only, quoted anyway: a keyword or a space works
        // and nothing can ride on them (they used to be concatenated)
        $quote = fn (string $name): string => $this->database->quoteName($name);

        $query = (new SelectQuery())
            ->select(array_map($quote, array_unique($columns)))
            ->from($quote($this->tableName()))
            ->where($quote($this->identifierColumn) . ' = :identifier')
            ->bindParam(':identifier', $identifier);

        $this->database->setQuery($query);

        $result = $this->database->loadAssoc();

        return $result ?: null;
    }

    /**
     * The table name to quote: the database's table prefix applied first, since the prefix
     * replacement skips "…" (the SQLite and PostgreSQL quote: "#__user" stayed a table named
     * #__user). `#__` + the table for a DatabaseInterface that is not a JDZ\Database\Database
     * (it has no prefix to read).
     */
    protected function tableName(): string
    {
        return $this->database instanceof Database
            ? $this->database->tablePrefix . $this->table
            : '#__' . $this->table;
    }

    /**
     * The table, without the `#__` prefix (added at query time).
     */
    public function setTable(string $table): static
    {
        $this->table = $table;
        return $this;
    }

    /**
     * The column the identifier is looked up in.
     */
    public function setIdentifierColumn(string $column): static
    {
        $this->identifierColumn = $column;
        return $this;
    }

    /**
     * Display columns to select too (username, firstname, lastname), only those the table has.
     *
     * @param list<string> $columns
     */
    public function setExtraColumns(array $columns): static
    {
        $this->extraColumns = $columns;
        return $this;
    }

    /**
     * The column holding the password hash.
     */
    public function setPasswordColumn(string $column): static
    {
        $this->passwordColumn = $column;
        return $this;
    }

    /**
     * Refuse a user whose banned column is set (USER_BANNED).
     */
    public function setCheckBanned(bool $check): static
    {
        $this->checkBanned = $check;
        return $this;
    }

    /**
     * Refuse a user whose confirmed column is empty (USER_NOT_CONFIRMED).
     */
    public function setCheckConfirmed(bool $check): static
    {
        $this->checkConfirmed = $check;
        return $this;
    }
}

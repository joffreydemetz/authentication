<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication\Tests\Connector;

use JDZ\Authentication\Authentication;
use JDZ\Authentication\AuthStatusEnum;
use JDZ\Authentication\Connector\DatabaseConnector;
use JDZ\Database\Contract\DatabaseInterface;
use JDZ\Database\DatabaseFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;

/**
 * DatabaseConnector on a real database: SQLite in memory, through jdz/database.
 */
#[RequiresPhpExtension('pdo_sqlite')]
class DatabaseConnectorSqliteTest extends TestCase
{
    private static function database(string $prefix): DatabaseInterface
    {
        $db = DatabaseFactory::create(['driver' => 'sqlite', 'dbname' => ':memory:', 'tblprefix' => $prefix]);

        $db->setQuery('CREATE TABLE #__user (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            firstname TEXT,
            banned INTEGER NOT NULL DEFAULT 0
        )');
        $db->execute();

        foreach ([['ann@example.com', 'secret', 'Ann', 0], ['bob@example.com', 'secret', 'Bob', 1]] as [$email, $password, $firstname, $banned]) {
            $db->setQuery('INSERT INTO #__user (email, password, firstname, banned) VALUES (:email, :password, :firstname, :banned)')
                ->bindValue(':email', $email)
                ->bindValue(':password', password_hash($password, PASSWORD_BCRYPT, ['cost' => 4]))
                ->bindValue(':firstname', $firstname)
                ->bindValue(':banned', $banned);
            $db->execute();
        }

        return $db;
    }

    /**
     * The table prefix is applied before the name is quoted: SQLite and PostgreSQL quote
     * with "…", which the prefix replacement skips (3.6.9 asked for a table named "#__user").
     */
    #[DataProvider('prefixes')]
    public function testTheTablePrefixIsApplied(string $prefix): void
    {
        $connector = (new DatabaseConnector(self::database($prefix)))
            ->setExtraColumns(['firstname'])
            ->setCheckBanned(true);
        $auth = (new Authentication())->addConnector($connector);

        $outcomes = array_map(
            static fn(array $credentials): AuthStatusEnum => $auth->authenticate($credentials)->getStatus(),
            [
                ['identifier' => 'ann@example.com', 'password' => 'secret'],
                ['identifier' => 'ann@example.com', 'password' => 'wrong'],
                ['identifier' => 'nobody@example.com', 'password' => 'secret'],
                ['identifier' => 'bob@example.com', 'password' => 'secret'],
            ],
        );

        $this->assertSame(
            [AuthStatusEnum::SUCCESS, AuthStatusEnum::INVALID_PASSWORD, AuthStatusEnum::USER_NOT_FOUND, AuthStatusEnum::USER_BANNED],
            $outcomes,
        );
        $this->assertSame('Ann', $auth->authenticate(['email' => 'ann@example.com', 'password' => 'secret'])->getFirstname());
    }

    public static function prefixes(): array
    {
        return [
            'a prefix' => ['app_'],
            'no prefix' => [''],
        ];
    }
}

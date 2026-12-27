<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication\Connector;

use JDZ\Authentication\AuthenticationResult;
use JDZ\Authentication\AuthStatusEnum;
use JDZ\Authentication\Contract\ConnectorInterface;

/**
 * The base of a connector: the dummy check that hides whether an account exists, and the
 * result factories. A connector of your own looks the user up, answers
 * createUserNotFoundResult($password) when there is none, verifies the password before
 * anything that depends on the account (banned, unconfirmed, locked), and only then
 * builds the success result.
 */
abstract class AbstractConnector implements ConnectorInterface
{
    /**
     * A bcrypt hash (cost 12, PASSWORD_DEFAULT's) of a random string nobody
     * knows. An unknown user's password is still verified against it, so looking up a
     * missing account costs the same hashing time as a wrong password.
     * A connector whose stored hashes use another algorithm or cost may override it, or
     * override dummyHash().
     */
    protected const string DUMMY_HASH = '$2y$12$S2sSWdKEG8AhsSokh1lkNOQ7G6ORDGR6ExqbokzUIyOHbTg3gOJUa';

    protected string $name = '';

    /**
     * The connector's name, also the type of the results it builds.
     */
    public function getName(): string
    {
        return $this->name;
    }

    /**
     * Whether the credentials carry an identifier and a password.
     *
     * @param array{identifier?: string, password?: string} $credentials
     */
    public function supports(array $credentials): bool
    {
        return isset($credentials['identifier']) && isset($credentials['password']);
    }

    /**
     * Whether $password matches the stored $hashedPassword (password_verify()).
     */
    protected function verifyPassword(#[\SensitiveParameter] string $password, string $hashedPassword): bool
    {
        return password_verify($password, $hashedPassword);
    }

    /**
     * The hash an unknown user's password is verified against: DUMMY_HASH, unless the
     * connector knows a hash of the same algorithm and cost as its users' (it should then
     * return that one).
     */
    protected function dummyHash(): string
    {
        return static::DUMMY_HASH;
    }

    /**
     * The USER_NOT_FOUND result, after the same verifyPassword() a known user goes through
     * (against dummyHash(), its outcome ignored): the response time does not tell whether
     * the account exists.
     */
    protected function createUserNotFoundResult(#[\SensitiveParameter] string $password): AuthenticationResult
    {
        $this->verifyPassword($password, $this->dummyHash());

        return $this->createFailureResult(AuthStatusEnum::USER_NOT_FOUND);
    }

    /**
     * A SUCCESS result of this connector's type, filled from the `email`, `username`,
     * `firstname` and `lastname` entries of $userData. A number is read as text (a
     * database driver may return native types); null and any other type are left out.
     *
     * @param array<string,mixed> $userData
     */
    protected function createSuccessResult(int|string|null $userId = null, array $userData = []): AuthenticationResult
    {
        $result = AuthenticationResult::success($userId);
        $result->setType($this->name);

        if (null !== ($email = self::text($userData['email'] ?? null))) {
            $result->setEmail($email);
        }
        if (null !== ($username = self::text($userData['username'] ?? null))) {
            $result->setUsername($username);
        }
        if (null !== ($firstname = self::text($userData['firstname'] ?? null))) {
            $result->setFirstname($firstname);
        }
        if (null !== ($lastname = self::text($userData['lastname'] ?? null))) {
            $result->setLastname($lastname);
        }

        return $result;
    }

    /**
     * The user id of a stored value: an int for an integer, also written as text (what some
     * database drivers return), the text itself for any other key (a UUID, `007`), null for
     * none.
     */
    protected static function userId(mixed $value): int|string|null
    {
        $id = self::text($value);

        return match (true) {
            null === $id, '' === $id => null,
            (string) (int) $id === $id => (int) $id,
            default => $id,
        };
    }

    /**
     * A FAILURE result of this connector's type; an empty $message falls back to the
     * status message.
     */
    protected function createFailureResult(AuthStatusEnum $status, string $message = ''): AuthenticationResult
    {
        $result = AuthenticationResult::failure($status, $message);
        $result->setType($this->name);
        return $result;
    }

    /**
     * A string as is, an int or a float as text, anything else as missing.
     */
    protected static function text(mixed $value): ?string
    {
        return is_string($value) || is_int($value) || is_float($value) ? (string) $value : null;
    }
}

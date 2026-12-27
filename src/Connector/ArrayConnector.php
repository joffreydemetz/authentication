<?php

declare(strict_types=1);

namespace JDZ\Authentication\Connector;

use JDZ\Authentication\AuthenticationResult;
use JDZ\Authentication\AuthStatusEnum;
use JDZ\Authentication\Contract\PasswordHasherInterface;

/**
 * An in-memory user list, keyed by identifier, checked through a password hasher of your
 * own (or compared in plain text).
 */
class ArrayConnector extends AbstractConnector
{
    protected string $name = 'array';

    /**
     * identifier => user: `id`, `password`, and optionally `email`, `firstname`, `lastname`
     * (the constructor's users are stored as given, so any entry may be missing)
     *
     * @var array<string, array<string, mixed>>
     */
    protected array $users = [];

    /**
     * $users are stored as given: their `password` must already be the hasher's hash (or
     * the plain password with $plainPasswords); addUser() hashes for you.
     *
     * @param array<string, array<string,mixed>> $users identifier => [id, password, email, firstname, lastname]
     */
    public function __construct(
        protected PasswordHasherInterface $passwordHasher,
        #[\SensitiveParameter]
        array $users = [],
        protected bool $plainPasswords = false,
    ) {
        $this->users = $users;
    }

    /**
     * Adds or replaces a user, its password hashed through the hasher (kept plain with
     * $plainPasswords); $data (email, firstname, lastname) cannot override the id or the
     * password.
     *
     * @param array<string,mixed> $data
     */
    public function addUser(string $identifier, #[\SensitiveParameter] string $password, int|string $id, array $data = []): void
    {
        $this->users[$identifier] = array_merge($data, [
            'id' => $id,
            'password' => $this->plainPasswords ? $password : $this->passwordHasher->hash($password),
        ]);
    }

    /**
     * Checks the credentials against the user list. A user's id given as an integer in text
     * is read as an int, any other text as it is; a user without a password never matches.
     *
     * @param array{identifier?: string, password?: string} $credentials
     */
    public function authenticate(#[\SensitiveParameter] array $credentials): AuthenticationResult
    {
        $identifier = $credentials['identifier'] ?? '';
        $password = $credentials['password'] ?? '';

        if (!isset($this->users[$identifier])) {
            return $this->createUserNotFoundResult($password);
        }

        $user = $this->users[$identifier];

        $stored = $user['password'] ?? null;

        if (!$this->verifyPassword($password, is_string($stored) || is_int($stored) ? (string) $stored : '')) {
            return $this->createFailureResult(AuthStatusEnum::INVALID_PASSWORD);
        }

        return $this->createSuccessResult(self::userId($user['id'] ?? null), [
            'email' => $user['email'] ?? $identifier,
            'firstname' => $user['firstname'] ?? '',
            'lastname' => $user['lastname'] ?? '',
        ]);
    }

    /**
     * The first user's stored password: a hash of the hasher's own algorithm and cost (the
     * fixed bcrypt DUMMY_HASH may mean nothing to another hasher), or with $plainPasswords a
     * plain one, compared the same way. DUMMY_HASH when there is no user.
     */
    protected function dummyHash(): string
    {
        $first = reset($this->users);
        $hash = is_array($first) ? ($first['password'] ?? null) : null;

        return is_string($hash) && '' !== $hash ? $hash : parent::dummyHash();
    }

    /**
     * Through the password hasher; in plain-password mode, $hashedPassword is the stored
     * plain password and the two are compared.
     */
    protected function verifyPassword(#[\SensitiveParameter] string $password, string $hashedPassword): bool
    {
        return $this->plainPasswords
            ? \hash_equals($hashedPassword, $password)
            : $this->passwordHasher->verify($password, $hashedPassword);
    }
}

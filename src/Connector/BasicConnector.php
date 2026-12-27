<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication\Connector;

use JDZ\Authentication\AuthenticationResult;
use JDZ\Authentication\AuthStatusEnum;

/**
 * One identifier and its password, plain or already hashed (any password_hash() format).
 */
class BasicConnector extends AbstractConnector
{
    protected string $name = 'basic';
    protected string $identifier;

    /** The password as given until the first login, then its hash (a given hash is kept). */
    protected string $password;

    /**
     * @throws \InvalidArgumentException when the identifier or the password is empty
     */
    public function __construct(string $identifier, #[\SensitiveParameter] string $password)
    {
        if ($identifier === '' || $password === '') {
            throw new \InvalidArgumentException('Identifier and password must be provided.');
        }

        $this->identifier = $identifier;
        // a plain password is hashed at the first login, not on every request that builds the connector
        $this->password = $password;
    }

    /**
     * Checks the credentials against the one identifier and password. The first call
     * hashes a plain password (bcrypt cost 12, the dummy hash's cost) whatever the
     * identifier, so a known and an unknown identifier cost the same.
     *
     * @param array{identifier?: string, password?: string} $credentials
     */
    public function authenticate(#[\SensitiveParameter] array $credentials): AuthenticationResult
    {
        $identifier = $credentials['identifier'] ?? '';
        $password = $credentials['password'] ?? '';

        if (null === password_get_info($this->password)['algo']) {
            $this->password = password_hash($this->password, PASSWORD_BCRYPT, ['cost' => 12]);
        }

        if ($identifier !== $this->identifier) {
            return $this->createUserNotFoundResult($password);
        }

        if (!$this->verifyPassword($password, $this->password)) {
            return $this->createFailureResult(AuthStatusEnum::INVALID_PASSWORD);
        }

        return $this->createSuccessResult(null, [
            'username' => $this->identifier,
        ]);
    }
}

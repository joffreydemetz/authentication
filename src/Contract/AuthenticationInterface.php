<?php

declare(strict_types=1);

namespace JDZ\Authentication\Contract;

use JDZ\Authentication\AuthenticationResult;

/**
 * Checks credentials (identifier, email or username, and password).
 */
interface AuthenticationInterface
{
    /**
     * The outcome of checking the credentials.
     *
     * @param array<string,mixed> $credentials
     */
    public function authenticate(array $credentials): AuthenticationResult;

    /**
     * Whether these credentials can be checked here.
     *
     * @param array<string,mixed> $credentials
     */
    public function supports(array $credentials): bool;
}

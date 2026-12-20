<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication\Contract;

use JDZ\Authentication\AuthenticationResult;

/**
 * One source of users in an Authentication chain.
 */
interface ConnectorInterface
{
    /**
     * The outcome for these credentials; USER_NOT_FOUND lets the chain try the next connector.
     *
     * @param array{identifier: string, password: string} $credentials normalised by Authentication
     */
    public function authenticate(array $credentials): AuthenticationResult;

    /**
     * Whether this connector can check these credentials.
     *
     * @param array{identifier: string, password: string} $credentials normalised by Authentication
     */
    public function supports(array $credentials): bool;

    /**
     * The connector's name, the type of its results.
     */
    public function getName(): string;
}

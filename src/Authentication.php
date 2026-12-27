<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication;

use JDZ\Authentication\Contract\AuthenticationInterface;
use JDZ\Authentication\Contract\ConnectorInterface;

/**
 * A chain of connectors that check credentials: the first one that knows the user decides.
 */
final class Authentication implements AuthenticationInterface
{
    /**
     * Trimmed around the identifier: trim()'s default list plus the form feed, which PHP 8.6
     * strips by default and 8.5 does not — the same identifier on every version.
     */
    private const string WHITESPACE = " \n\r\t\v\0\f";

    /** @var list<array{connector: ConnectorInterface, priority: int}> */
    private array $connectors = [];

    /**
     * Adds a connector; connectors run by descending priority, then in the order added.
     */
    public function addConnector(ConnectorInterface $connector, int $priority = 0): static
    {
        $this->connectors[] = [
            'connector' => $connector,
            'priority' => $priority,
        ];

        usort($this->connectors, fn($a, $b) => $b['priority'] <=> $a['priority']);

        return $this;
    }

    /**
     * Checks the credentials against the connectors. The identifier is read from
     * `identifier`, else `email`, else `username` (trimmed), the password from `password`;
     * an empty one fails before any connector runs. Each connector that supports the
     * credentials is tried in turn: a success is returned stamped with the identifier, a
     * USER_NOT_FOUND falls through to the next connector, any other failure stops the chain.
     * When no connector knows the user, the result is USER_NOT_FOUND.
     *
     * Each connector that does not know the user spends one dummy password check, so with
     * several connectors an unknown identifier costs more than a user of the first one.
     *
     * @param array<string,mixed> $credentials
     */
    public function authenticate(#[\SensitiveParameter] array $credentials): AuthenticationResult
    {
        $normalizedCredentials = $this->normalize($credentials);
        $identifier = $normalizedCredentials['identifier'];

        // '' only: "0" is a valid identifier or password (empty() refused it)
        if ('' === $identifier) {
            return AuthenticationResult::failure(AuthStatusEnum::EMPTY_IDENTIFIER);
        }

        if ('' === $normalizedCredentials['password']) {
            return AuthenticationResult::failure(AuthStatusEnum::EMPTY_PASSWORD);
        }

        foreach ($this->connectors as $entry) {
            $connector = $entry['connector'];

            if (!$connector->supports($normalizedCredentials)) {
                continue;
            }

            $result = $connector->authenticate($normalizedCredentials);

            if ($result->isSuccess()) {
                $result->setIdentifier($identifier);
                return $result;
            }

            // If connector explicitly handled this (not just "not found"), stop here
            if ($result->getStatus() !== AuthStatusEnum::USER_NOT_FOUND) {
                return $result;
            }
        }

        return AuthenticationResult::failure(
            AuthStatusEnum::USER_NOT_FOUND,
            'Invalid credentials',
        );
    }

    /**
     * Whether at least one connector supports the credentials, normalised as authenticate()
     * does.
     *
     * @param array<string,mixed> $credentials
     */
    public function supports(array $credentials): bool
    {
        // the credentials the connectors would get from authenticate()
        $normalizedCredentials = $this->normalize($credentials);

        foreach ($this->connectors as $entry) {
            if ($entry['connector']->supports($normalizedCredentials)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The identifier (identifier > email > username, trimmed) and the password as
     * strings. Visitors control these values: a number is read as text, anything
     * else (an array, a boolean) as missing — never a TypeError.
     *
     * @param array<string,mixed> $credentials
     * @return array{identifier: string, password: string}
     */
    private function normalize(array $credentials): array
    {
        return [
            'identifier' => trim(self::credential($credentials['identifier'] ?? $credentials['email'] ?? $credentials['username'] ?? ''), self::WHITESPACE),
            'password' => self::credential($credentials['password'] ?? ''),
        ];
    }

    private static function credential(mixed $value): string
    {
        return is_string($value) || is_int($value) || is_float($value) ? (string) $value : '';
    }

    /**
     * The connectors, in the order they run.
     *
     * @return list<ConnectorInterface>
     */
    public function getConnectors(): array
    {
        return array_map(fn($entry) => $entry['connector'], $this->connectors);
    }
}

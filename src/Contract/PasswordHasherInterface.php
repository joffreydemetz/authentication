<?php

declare(strict_types=1);

/**
 * @author    Joffrey Demetz <joffrey.demetz@gmail.com>
 * @license   MIT License; <https://opensource.org/licenses/MIT>
 */

namespace JDZ\Authentication\Contract;

/**
 * The password hasher ArrayConnector hashes and verifies through.
 */
interface PasswordHasherInterface
{
    /**
     * The hash of $plainPassword, to store.
     */
    public function hash(string $plainPassword): string;

    /**
     * Whether $plainPassword matches the stored $hashedPassword.
     */
    public function verify(string $plainPassword, string $hashedPassword): bool;
}

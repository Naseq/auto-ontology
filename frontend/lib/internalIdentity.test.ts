// SPDX-FileCopyrightText: Copyright (c) 2026, NVIDIA CORPORATION & AFFILIATES.
// All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	buildInternalIdentityHeaders,
	INTERNAL_USER_HEADER,
	INTERNAL_USER_SIGNATURE_HEADER,
	signInternalUser,
} from './internalIdentity';

const originalInternalSecret = process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET;
const originalAuthSecret = process.env.AUTH_SECRET;

beforeEach(() => {
	vi.spyOn(Date, 'now').mockReturnValue(1700000000000);
	delete process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET;
	delete process.env.AUTH_SECRET;
});

afterEach(() => {
	vi.restoreAllMocks();
	if (originalInternalSecret === undefined) {
		delete process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET;
	} else {
		process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET = originalInternalSecret;
	}
	if (originalAuthSecret === undefined) {
		delete process.env.AUTH_SECRET;
	} else {
		process.env.AUTH_SECRET = originalAuthSecret;
	}
});

describe('internalIdentity', () => {
	it('signs with AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET matching Python vectors', () => {
		process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET = 'super-secret-key';
		process.env.AUTH_SECRET = '';

		expect(buildInternalIdentityHeaders('admin-1')).toEqual({
			[INTERNAL_USER_HEADER]: 'admin-1',
			[INTERNAL_USER_SIGNATURE_HEADER]:
				'v1:1700000000:21dc507332870f038ec212ee09050bbe5e0a556c7b990dd5bc0020d5e0f64743',
		});

		process.env.AUTH_SECRET = 'other-auth-secret';
		expect(signInternalUser('user:special/123+é')).toBe(
			'v1:1700000000:c4ffdbc78725ee528bb8019611402e5257dc0b8522d6e641b0284c367465eaaf',
		);
	});

	it('derives a key from AUTH_SECRET when internal secret is unset or empty', () => {
		process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET = '';
		process.env.AUTH_SECRET = 'better-auth-secret-42';
		expect(signInternalUser('admin-1')).toBe(
			'v1:1700000000:bddce5cefcf39dab0acc95cb6ce91b18edcfbed9470d4e03d8e42a82baf8a27d',
		);

		delete process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET;
		expect(signInternalUser('viewer-99')).toBe(
			'v1:1700000000:a08f03bafd2e324498e94286c4dbe69c48f654432c45a51de4e5adfbb80e8bab',
		);
	});

	it('fails closed when no secret is set or internal secret is blank', () => {
		expect(() => signInternalUser('admin-1')).toThrow();

		process.env.AUTH_SECRET = 'better-auth-secret-42';
		process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET = '   ';
		expect(() => signInternalUser('admin-1')).toThrow();
	});

	it('binds the issuance timestamp into the signature', () => {
		process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET = 'super-secret-key';
		const first = signInternalUser('admin-1');
		vi.mocked(Date.now).mockReturnValue(1700000001000);
		const next = signInternalUser('admin-1');
		expect(next).toMatch(/^v1:1700000001:[a-f0-9]{64}$/);
		expect(next.split(':')[2]).not.toBe(first.split(':')[2]);
	});

	it('normalizes only ASCII secret padding, matching Python', () => {
		process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET = ' \tsecret\r\n';
		const padded = signInternalUser('admin-1');
		process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET = 'secret';
		expect(signInternalUser('admin-1')).toBe(padded);
		for (const secret of ['\ufeffsecret', '\x1csecret']) {
			process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET = secret;
			expect(signInternalUser('admin-1')).not.toBe(padded);
		}
	});

	it('rejects blank, padded, or control-character user ids', () => {
		process.env.AUTO_ONTOLOGY_INTERNAL_AUTH_SECRET = 'super-secret-key';

		for (const bad of ['', '   ', ' admin-1', 'admin-1 ', 'admin-1\n', 'admin\x001']) {
			expect(() => signInternalUser(bad)).toThrow();
		}
	});
});

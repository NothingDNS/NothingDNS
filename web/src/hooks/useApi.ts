import { useMutation, useQueryClient } from "@tanstack/react-query";
import { z, type ZodType } from "zod";

import { decodeResponse } from "@/lib/api";
import { useAuthStore } from "@/stores/authStore";

const MessageResponseSchema = z.object({
	message: z.string().optional(),
});

// Helper to get auth token from the in-memory Zustand store only (LOW-005).
// Never read from document.cookie — the backend cookie is HttpOnly.
function getToken(): string | null {
	return useAuthStore.getState().token;
}

async function fetchApi<T>(
	path: string,
	options?: RequestInit,
	schema?: ZodType<T>,
): Promise<T> {
	const headers: Record<string, string> = {
		"Content-Type": "application/json",
	};
	const token = getToken();
	if (token) headers.Authorization = `Bearer ${token}`;

	const controller = new AbortController();
	const timeout = setTimeout(() => controller.abort(), 10_000);
	try {
		const resp = await fetch(path, { ...options, headers, signal: controller.signal });
		return await decodeResponse(resp, schema);
	} finally {
		clearTimeout(timeout);
	}
}

// NOTE: read-only data hooks (zones, users, query-log, etc.) were removed —
// every page calls the `api()`/`fetchApi()` helpers directly. Only the
// config-mutation hooks below are consumed (by settings.tsx). Re-add a
// typed query hook here only when a page actually adopts it.

// Update Logging Config Mutation
interface LoggingConfigRequest {
	level: string;
}

export function useUpdateLoggingConfig() {
	const queryClient = useQueryClient();

	return useMutation({
		mutationFn: (data: LoggingConfigRequest) =>
			fetchApi("/api/v1/config/logging", {
				method: "PUT",
				body: JSON.stringify(data),
			}, MessageResponseSchema),
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["server-config"] });
		},
	});
}

// Update RRL Config Mutation
interface RRLConfigRequest {
	enabled: boolean;
	rate: number;
	burst: number;
	max_buckets?: number;
}

export function useUpdateRRLConfig() {
	const queryClient = useQueryClient();

	return useMutation({
		mutationFn: (data: RRLConfigRequest) =>
			fetchApi("/api/v1/config/rrl", {
				method: "PUT",
				body: JSON.stringify(data),
			}, MessageResponseSchema),
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["server-config"] });
		},
	});
}

// Update Cache Config Mutation
interface CacheConfigRequest {
	enabled: boolean;
	size: number;
	default_ttl: number;
	max_ttl: number;
	min_ttl: number;
	negative_ttl: number;
	prefetch: boolean;
	prefetch_threshold: number;
	serve_stale: boolean;
	stale_grace_secs: number;
}

export function useUpdateCacheConfig() {
	const queryClient = useQueryClient();

	return useMutation({
		mutationFn: (data: CacheConfigRequest) =>
			fetchApi("/api/v1/config/cache", {
				method: "PUT",
				body: JSON.stringify(data),
			}, MessageResponseSchema),
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["server-config"] });
		},
	});
}

export interface ResolutionConfigRequest {
	recursive?: boolean;
	authoritative_only?: boolean;
	max_depth?: number;
	timeout?: string;
	edns0_buffer_size?: number;
	qname_minimization?: boolean;
	use_0x20?: boolean;
}

export function useUpdateResolutionConfig() {
	const queryClient = useQueryClient();

	return useMutation({
		mutationFn: (data: ResolutionConfigRequest) =>
			fetchApi("/api/v1/config/resolution", {
				method: "PUT",
				body: JSON.stringify(data),
			}, MessageResponseSchema),
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["server-config"] });
		},
	});
}

export function useUpdateDNS64Config() {
	const queryClient = useQueryClient();

	return useMutation({
		mutationFn: (data: { enabled: boolean }) =>
			fetchApi("/api/v1/config/dns64", {
				method: "PUT",
				body: JSON.stringify(data),
			}, MessageResponseSchema),
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["server-config"] });
		},
	});
}

export function useUpdateCookieConfig() {
	const queryClient = useQueryClient();

	return useMutation({
		mutationFn: (data: { enabled: boolean }) =>
			fetchApi("/api/v1/config/cookie", {
				method: "PUT",
				body: JSON.stringify(data),
			}, MessageResponseSchema),
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["server-config"] });
		},
	});
}

export function useUpdateUpstreamServer() {
	const queryClient = useQueryClient();

	return useMutation({
		mutationFn: (data: { action: "add" | "remove"; server: string }) =>
			fetchApi("/api/v1/upstreams", {
				method: "PUT",
				body: JSON.stringify(data),
			}, MessageResponseSchema),
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["server-config"] });
		},
	});
}

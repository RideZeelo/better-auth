import { isAPIError } from "@better-auth/core/utils/is-api-error";
import type { GenericEndpointContext } from "better-auth";

export type SignInProvisioningError = {
	error: string;
	description?: string;
};

/**
 * Runs the steps that follow a committed SSO sign-in (`provisionUser` and
 * organization assignment). The session already exists at that point, so a
 * failure would otherwise leave it behind and surface as a raw error on the
 * callback. On failure this deletes the session and returns an error the
 * callback can redirect with.
 */
export async function runSignInProvisioning(
	ctx: GenericEndpointContext,
	session: { token: string },
	steps: () => Promise<void>,
): Promise<SignInProvisioningError | null> {
	try {
		await steps();
		return null;
	} catch (e) {
		await ctx.context.internalAdapter
			.deleteSession(session.token)
			.catch((deleteError: unknown) =>
				ctx.context.logger.error(
					"Failed to delete the session of a failed SSO sign-in",
					deleteError,
				),
			);
		if (isAPIError(e) && e.body?.code) {
			return {
				error: e.body.code,
				...(e.body.message ? { description: e.body.message } : {}),
			};
		}
		ctx.context.logger.error("SSO sign-in provisioning failed", e);
		return { error: "provisioning_failed" };
	}
}

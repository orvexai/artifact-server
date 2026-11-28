import {createHash} from "node:crypto";
import {createServer, type Server} from "node:http";
import path from "node:path";
import {DatabaseSync} from "node:sqlite";

import {
  CLIENT_CAPABILITIES_META_KEY,
  CLIENT_INFO_META_KEY,
  PROTOCOL_VERSION_META_KEY,
} from "@modelcontextprotocol/server";
import {
  exportJWK,
  generateKeyPair,
  SignJWT,
  type CryptoKey,
  type JWK,
  type JWTPayload,
} from "jose";
import {Effect, Predicate, Redacted} from "effect";
import {afterEach, beforeEach, describe, expect, test} from "vitest";
import {z} from "zod";

import {createOidcHostedAuthentication} from
  "../../src/identity/oidc-hosted-authentication.js";
import {startOidcHostedAuthentication} from
  "../../src/identity/oidc-hosted-authentication.js";
import {OidcMcpBearerVerifier} from
  "../../src/identity/oidc-mcp-bearer-verifier.js";
import {createKeycloakOrganizationMembershipResolver} from
  "../../src/external-storage/organization-memberships.js";
import type {OrganizationRecord} from
  "../../src/external-storage/organization-registry.js";
import {loadOidcAuthorizationServer} from
  "../../src/identity/oidc-oauth-metadata.js";
import type {ExternalMcpBearerVerifier} from
  "../../src/application/authentication.js";
import {
  createTestInstallation,
  removeTestInstallation,
  type RunningTestServer,
  startTestServer,
  storeTestGroupRoles,
  storeTestKeeper,
  testKeeperEmail,
  type TestInstallation,
} from "../support/runtime-harness.js";

const protocolVersion = "2026-07-28";
const realmPath = "/realms/artifact";
const resource = "https://staging.artifactserver.test/mcp";
const subject = "9f1d2c3b-0000-4000-8000-artifactserver";
const userEmail = "administrator@example.test";
const administratorGroup = "artifact-admins";
const memberGroup = "artifact-users";
const memberRowSchema = z.object({
  email: z.string(),
  id: z.string(),
  role: z.string(),
  status: z.string(),
});

describe("generic OIDC MCP authorization", () => {
  let installation: TestInstallation;
  let issuer: string;
  let keyId: string;
  let privateKey: CryptoKey;
  let provider: ProviderBoundary;
  let server: RunningTestServer;

  beforeEach(async () => {
    const keys = await generateKeyPair("RS256");
    privateKey = keys.privateKey;
    keyId = crypto.randomUUID();
    const publicJwk = await exportJWK(keys.publicKey);
    provider = await startProviderBoundary({
      jwk: {...publicJwk, alg: "RS256", kid: keyId, use: "sig"},
    });
    issuer = provider.issuer;
    const authorizationServer = await loadOidcAuthorizationServer(issuer);
    installation = await createTestInstallation();
    server = await startTestServer(installation, {
      bootstrapAdministratorEmail: userEmail,
      externalMcpOAuthVerifier: new OidcMcpBearerVerifier({
        audience: resource,
        issuer,
        jwksUri: authorizationServer.jwksUri,
        userInfoEndpoint: authorizationServer.userInfoEndpoint,
      }),
      mcpOAuthResource: {
        authorizationServerMetadata: authorizationServer.metadata,
        resource,
      },
    });
  });

  afterEach(async () => {
    await server.stop();
    await provider.close();
    await removeTestInstallation(installation);
  });

  test("flag-off HTTP routes and MCP tools omit organization member reactivation", async () => {
    const http = await fetch(`${server.baseUrl}/api/v1/members/member-example/reactivate`, {
      body: "{}",
      headers: {
        Authorization: `Bearer ${installation.apiToken}`,
        "Content-Type": "application/json",
      },
      method: "POST",
    });
    expect(http.status).toBe(404);

    const tools = await fetch(`${server.baseUrl}/mcp`, {
      body: JSON.stringify({
        id: 9,
        jsonrpc: "2.0",
        method: "tools/list",
        params: {
          _meta: {
            [CLIENT_CAPABILITIES_META_KEY]: {},
            [CLIENT_INFO_META_KEY]: {name: "artifact-server-test", version: "1"},
            [PROTOCOL_VERSION_META_KEY]: protocolVersion,
          },
        },
      }),
      headers: {
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${installation.apiToken}`,
        "Content-Type": "application/json",
        "MCP-Protocol-Version": protocolVersion,
        "Mcp-Method": "tools/list",
      },
      method: "POST",
    });
    const payload = await tools.text();
    expect(tools.status).toBe(200);
    const message = payload.split("\n").find((line) => line.startsWith("data: "))?.slice(6) ?? payload;
    const listed = z.object({result: z.object({tools: z.array(z.object({name: z.string()}))})})
      .parse(JSON.parse(message));
    expect(listed.result.tools.map(({name}) => name)).not.toContain("member_reactivate");
  });

  test("discovery accepts one realm-path issuer and refuses a weaker contract", async () => {
    expect.hasAssertions();
    const authorizationServer = await loadOidcAuthorizationServer(issuer);
    expect(authorizationServer.metadata).toMatchObject({issuer});
    expect(authorizationServer.jwksUri).toBe(
      `${issuer}/protocol/openid-connect/certs`,
    );
    expect(authorizationServer.userInfoEndpoint).toBe(
      `${issuer}/protocol/openid-connect/userinfo`,
    );

    await expect(loadOidcAuthorizationServer(issuer, {
      fetch: async () => documentResponse({
        ...discoveryDocument(issuer),
        issuer: "https://attacker.example",
      }),
    })).rejects.toThrow("different issuer");
    await expect(loadOidcAuthorizationServer(issuer, {
      fetch: async () => documentResponse({
        ...discoveryDocument(issuer),
        code_challenge_methods_supported: ["plain"],
      }),
    })).rejects.toThrow("S256 PKCE");
    await expect(loadOidcAuthorizationServer(issuer, {
      fetch: async () => documentResponse({
        ...discoveryDocument(issuer),
        response_types_supported: ["token"],
      }),
    })).rejects.toThrow("authorization code login");
    await expect(loadOidcAuthorizationServer(issuer, {
      fetch: async () => documentResponse({
        ...discoveryDocument(issuer),
        registration_endpoint: "http://attacker.example/register",
      }),
    })).rejects.toThrow("registration endpoint");
  });

  test("configured project provisioners require the API audience", async () => {
    const apiResource = "https://artifacts.example.test/api";
    const verifier = new OidcMcpBearerVerifier({
      audience: resource,
      provisionerAudience: apiResource,
      issuer,
      jwksUri: `${issuer}/protocol/openid-connect/certs`,
      serviceClients: ["tenant-cli"],
      provisionerClients: ["tenant-cli"],
    });
    const apiToken = await issueToken({
      audience: apiResource,
      extraClaims: {
        azp: "tenant-cli",
        preferred_username: "service-account-tenant-cli",
      },
      profile: false,
    });
    const verified = await Effect.runPromise(
      verifier.verify(Redacted.make(apiToken)),
    );
    const identity = await Effect.runPromise(
      verifier.resolveIdentity(verified, Redacted.make(apiToken)),
    );
    expect(identity).toMatchObject({
      provisionProjectsServiceAccount: true,
      serviceAccount: true,
    });

    await expect(verifiedSubject(verifier, await issueToken({
      extraClaims: {
        azp: "tenant-cli",
        preferred_username: "service-account-tenant-cli",
      },
      profile: false,
    }))).rejects.toThrow("configured API resource");
  });

  test("Orvex keeps its legacy audience while other organizations rebind it", async () => {
    const apiResource = "https://artifacts.example.test/o/acme/api";
    const mcpResource = "https://artifacts.example.test/o/acme/mcp";
    const legacyApiResource = "https://artifacts.example.test/api";
    const orvexVerifier = new OidcMcpBearerVerifier({
      audience: resource,
      provisionerAudience: legacyApiResource,
      issuer,
      jwksUri: `${issuer}/protocol/openid-connect/certs`,
      serviceClients: ["tenant-cli"],
      provisionerClients: ["tenant-cli"],
    });
    const orvexToken = await issueToken({
      audience: legacyApiResource,
      extraClaims: {
        azp: "tenant-cli",
        preferred_username: "service-account-tenant-cli",
      },
      profile: false,
    });
    await expect(verifiedSubject(orvexVerifier, orvexToken)).resolves.toBe(subject);

    const verifier = orvexVerifier.forApplicationResources({apiResource, mcpResource});
    const provisionerToken = await issueToken({
      audience: apiResource,
      extraClaims: {
        azp: "tenant-cli",
        preferred_username: "service-account-tenant-cli",
      },
      profile: false,
    });
    await expect(verifiedSubject(verifier, provisionerToken))
      .resolves.toBe(subject);

    const oldAudienceToken = await issueToken({
      audience: legacyApiResource,
      extraClaims: {
        azp: "tenant-cli",
        preferred_username: "service-account-tenant-cli",
      },
      profile: false,
    });
    await expect(verifiedSubject(verifier, oldAudienceToken))
      .rejects.toThrow("another resource");
  });

  test("organization OAuth admission is checked from every current access token", async () => {
    const alias = "smoketest";
    const id = "1f91f545-13d4-448f-839c-485274165908";
    const verifier = new OidcMcpBearerVerifier({
      audience: resource,
      issuer,
      jwksUri: `${issuer}/protocol/openid-connect/certs`,
    }).forOrganization({alias, id});
    const tokenFor = (groups: readonly string[] | undefined, organizationId = id) =>
      issueToken({
        extraClaims: {
          organization: {[alias]: {id: organizationId, groups}},
        },
      });
    const resolve = async (token: string) => {
      const verified = await Effect.runPromise(verifier.verify(Redacted.make(token)));
      return Effect.runPromise(verifier.resolveIdentity(verified, Redacted.make(token)));
    };

    const owner = await resolve(await tokenFor(["/owner"]));
    expect(owner.organizationMembership?.role).toBe("owner");
    const editorAfterDemotion = await resolve(await tokenFor(["/editor"]));
    expect(editorAfterDemotion.organizationMembership?.role).toBe("member");
    const removed = await tokenFor(undefined);
    await expect(resolve(removed)).rejects.toThrow("not admitted to this organization");
    const replacedOrganization = await tokenFor(["/owner"], crypto.randomUUID());
    await expect(resolve(replacedOrganization)).rejects.toThrow("not admitted to this organization");
  });

  test("AUTH-031-B: root bearer tokens carry verified organization memberships into the membership resolver", async () => {
    const id = "1f91f545-13d4-448f-839c-485274165908";
    const organization = {acme: {id, groups: ["/editor"]}};
    const identityFrom = async (verifier: OidcMcpBearerVerifier, token: string) => {
      const credential = Redacted.make(token);
      const verified = await Effect.runPromise(verifier.verify(credential));
      return Effect.runPromise(verifier.resolveIdentity(verified, credential));
    };
    const verifier = new OidcMcpBearerVerifier({
      audience: resource,
      issuer,
      jwksUri: `${issuer}/protocol/openid-connect/certs`,
      userInfoEndpoint: `${issuer}/protocol/openid-connect/userinfo`,
    });
    const record: OrganizationRecord = {
      admissionPolicy: null,
      displayName: "Acme",
      embedOrigins: [],
      id: "organization-record-id",
      keycloakId: id,
      registryVersion: "1",
      routeId: "acme1234",
      slug: "acme",
      status: "active",
    };
    const resolver = createKeycloakOrganizationMembershipResolver(async (slug) =>
      slug === "acme" ? record : null
    );

    const emailIdentity = await identityFrom(verifier, await issueToken({
      extraClaims: {organization},
    }));
    expect(emailIdentity.organizations).toEqual(organization);
    expect(await resolver.forIdentity(emailIdentity)).toEqual([
      {displayName: "Acme", role: "member", slug: "acme"},
    ]);

    provider.setUserInfoOrganizations({forged: {id: crypto.randomUUID(), groups: ["/owner"]}});
    const userInfoIdentity = await identityFrom(verifier, await issueToken({
      extraClaims: {organization},
      profile: false,
    }));
    expect(userInfoIdentity.organizations).toEqual(organization);
    expect(userInfoIdentity.organizations).not.toHaveProperty("forged");
  });

  test("AUTH-031-F: root bearer tokens list no organization they are not verified members of", async () => {
    const id = "1f91f545-13d4-448f-839c-485274165908";
    const validOrganization = {acme: {id, groups: ["/editor"]}};
    const identityFrom = async (verifier: OidcMcpBearerVerifier, token: string) => {
      const credential = Redacted.make(token);
      const verified = await Effect.runPromise(verifier.verify(credential));
      return Effect.runPromise(verifier.resolveIdentity(verified, credential));
    };
    const verifier = new OidcMcpBearerVerifier({
      audience: resource,
      issuer,
      jwksUri: `${issuer}/protocol/openid-connect/certs`,
      serviceClients: ["tenant-cli"],
    });
    const record: OrganizationRecord = {
      admissionPolicy: null,
      displayName: "Acme",
      embedOrigins: [],
      id: "organization-record-id",
      keycloakId: id,
      registryVersion: "1",
      routeId: "acme1234",
      slug: "acme",
      status: "active",
    };
    const resolver = createKeycloakOrganizationMembershipResolver(async (slug) =>
      slug === "acme" ? record : null
    );
    const validIdentity = await identityFrom(verifier, await issueToken({
      extraClaims: {organization: validOrganization},
    }));
    expect(await resolver.forIdentity(validIdentity)).toHaveLength(1);
    expect(await resolver.forIdentity({...validIdentity, serviceAccount: true})).toEqual([]);

    const noClaim = await identityFrom(verifier, await issueToken({}));
    expect(noClaim.organizations).toEqual({});
    expect(await resolver.forIdentity(noClaim)).toEqual([]);

    const malformedClaim = await identityFrom(verifier, await issueToken({
      extraClaims: {organization: "not-an-object"},
    }));
    expect(malformedClaim.organizations).toEqual({});
    expect(await resolver.forIdentity(malformedClaim)).toEqual([]);

    await Promise.all([
      {acme: {id: crypto.randomUUID(), groups: ["/editor"]}},
      {acme: {id, groups: ["/other"]}},
    ].map(async (organization) => {
      const identity = await identityFrom(verifier, await issueToken({
        extraClaims: {organization},
      }));
      expect(await resolver.forIdentity(identity)).toEqual([]);
    }));

    const suspendedResolver = createKeycloakOrganizationMembershipResolver(async (slug) =>
      slug === "acme" ? {...record, status: "suspended"} : null
    );
    expect(await suspendedResolver.forIdentity(validIdentity)).toEqual([]);

    const serviceVerifier = new OidcMcpBearerVerifier({
      audience: resource,
      issuer,
      jwksUri: `${issuer}/protocol/openid-connect/certs`,
      serviceClients: ["tenant-cli"],
    });
    const serviceIdentity = await identityFrom(serviceVerifier, await issueToken({
      extraClaims: {
        azp: "tenant-cli",
        organization: validOrganization,
        preferred_username: "service-account-tenant-cli",
      },
      profile: false,
    }));
    expect(serviceIdentity.organizations).toBeUndefined();
    expect(await resolver.forIdentity(serviceIdentity)).toEqual([]);

    const emailServiceIdentity = await identityFrom(serviceVerifier, await issueToken({
      extraClaims: {
        azp: "tenant-cli",
        email: "service-account@tenant.test",
        organization: validOrganization,
        preferred_username: "service-account-tenant-cli",
      },
      profile: false,
    }));
    expect(emailServiceIdentity.organizations).toBeUndefined();
    expect(await resolver.forIdentity(emailServiceIdentity)).toEqual([]);
  });

  test("memoizes the org-rebound verifier and its JWKS set", async () => {
    const hosted = await startOidcHostedAuthentication({
      applicationOrigin: "https://staging.artifactserver.test",
      clientId: "artifact-server",
      clientSecret: null,
      issuer,
      scopes: "openid email profile",
    });
    try {
      const verifier = hosted.externalMcpOAuthVerifier.forApplicationResources?.({
        apiResource: "https://staging.artifactserver.test/o/acme/api",
        mcpResource: "https://staging.artifactserver.test/o/acme/mcp",
      });
      if (verifier === undefined) throw new Error("OIDC verifier cannot be rebound.");
      const token = await issueToken({
        audience: "https://staging.artifactserver.test/o/acme/mcp",
      });
      await expect(verifiedSubject(verifier, token)).resolves.toBe(subject);
      await expect(verifiedSubject(verifier, token)).resolves.toBe(subject);
      expect(provider.keySetRequests()).toBe(1);
    } finally {
      hosted.close();
    }
  });

  test("the discovered hosted verifier composes application resources and organization admission", async () => {
    const alias = "hosted-org";
    const id = crypto.randomUUID();
    const mcpResource = "https://staging.artifactserver.test/o/hosted-org/mcp";
    const hosted = await startOidcHostedAuthentication({
      applicationOrigin: "https://staging.artifactserver.test",
      clientId: "artifact-server",
      clientSecret: null,
      issuer,
      scopes: "openid email profile",
    });
    try {
      const applicationScoped = hosted.externalMcpOAuthVerifier.forApplicationResources?.({
        apiResource: "https://staging.artifactserver.test/o/hosted-org/api",
        mcpResource,
      });
      const verifier = applicationScoped?.forOrganization?.({alias, id});
      if (verifier === undefined) {
        throw new Error("The discovered hosted verifier cannot bind an organization.");
      }
      const token = await issueToken({
        audience: mcpResource,
        extraClaims: {
          organization: {[alias]: {id, groups: ["/editor"]}},
        },
      });
      const credential = Redacted.make(token);
      const verified = await Effect.runPromise(verifier.verify(credential));
      const identity = await Effect.runPromise(verifier.resolveIdentity(verified, credential));
      expect(identity.organizationMembership).toMatchObject({alias, id, role: "member"});
      expect(provider.keySetRequests()).toBe(1);
    } finally {
      hosted.close();
    }
  });

  test("a human token using a provisioner azp is refused and never falls back to userinfo", async () => {
    const apiResource = "https://artifacts.example.test/api";
    const verifier = new OidcMcpBearerVerifier({
      audience: resource,
      provisionerAudience: apiResource,
      issuer,
      jwksUri: `${issuer}/protocol/openid-connect/certs`,
      serviceClients: ["tenant-cli"],
      provisionerClients: ["tenant-cli"],
      userInfoEndpoint: `${issuer}/protocol/openid-connect/userinfo`,
    });
    const humanToken = await issueToken({
      audience: apiResource,
      extraClaims: {
        azp: "tenant-cli",
        email: userEmail,
        preferred_username: "daniel",
      },
    });
    await server.stop();
    const authorizationServer = await loadOidcAuthorizationServer(issuer);
    server = await startTestServer(installation, {
      bootstrapAdministratorEmail: userEmail,
      externalMcpOAuthVerifier: verifier,
      mcpOAuthResource: {authorizationServerMetadata: authorizationServer.metadata, resource},
    });
    expect((await mcpDiscovery(await issueToken({}))).status).toBe(200);
    const refusedAtMcp = await fetch(`${server.baseUrl}/mcp`, {
      body: JSON.stringify({id: 1, jsonrpc: "2.0", method: "tools/list", params: {}}),
      headers: {
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${humanToken}`,
        "Content-Type": "application/json",
        "MCP-Protocol-Version": protocolVersion,
        "Mcp-Method": "tools/list",
      },
      method: "POST",
    });
    expect(refusedAtMcp.status).toBe(401);
    const verified = await Effect.runPromise(verifier.verify(Redacted.make(humanToken)));
    await expect(Effect.runPromise(
      verifier.resolveIdentity(verified, Redacted.make(humanToken)),
    )).rejects.toThrow("must not contain an email identity");
    expect(provider.userInfoRequests()).toBe(0);

    const wrongServiceName = await issueToken({
      audience: apiResource,
      extraClaims: {
        azp: "tenant-cli",
        preferred_username: "tenant-cli",
      },
      profile: false,
    });
    const wrongVerified = await Effect.runPromise(verifier.verify(Redacted.make(wrongServiceName)));
    await expect(Effect.runPromise(
      verifier.resolveIdentity(wrongVerified, Redacted.make(wrongServiceName)),
    )).rejects.toThrow("must identify its configured service account");
    expect(provider.userInfoRequests()).toBe(0);
  });

  test("provisioning capability requires at least the Operator group role", async () => {
    await server.stop();
    const authorizationServer = await loadOidcAuthorizationServer(issuer);
    const apiResource = "https://artifacts.example.test/api";
    server = await startTestServer(installation, {
      bootstrapAdministratorEmail: userEmail,
      externalMcpOAuthVerifier: new OidcMcpBearerVerifier({
        audience: resource,
        provisionerAudience: apiResource,
        issuer,
        jwksUri: authorizationServer.jwksUri,
        groupsClaim: "groups",
        serviceClients: ["tenant-cli"],
        provisionerClients: ["tenant-cli"],
        provisionerGroupPrefixes: ["/Tenant/"],
      }),
      groupRolePolicy: {
        seed: [
          {role: "member", selector: "/Tenant/Operator"},
          {role: "viewer", selector: "/Tenant/Viewer"},
          {role: "guest", selector: "/Tenant/Guest"},
        ],
      },
      mcpOAuthResource: {authorizationServerMetadata: authorizationServer.metadata, resource},
    });

    const groupNames = ["/Tenant/Operator", "/Tenant/Viewer", "/Tenant/Guest"] as const;
    const responses = await Promise.all(groupNames.map(async (group) => {
      const token = await issueToken({
        audience: apiResource,
        extraClaims: {azp: "tenant-cli", preferred_username: "service-account-tenant-cli"},
        groups: [group],
        profile: false,
      });
      return fetch(`${server.baseUrl}/mcp`, {
        body: JSON.stringify({
          id: 1,
          jsonrpc: "2.0",
          method: "tools/list",
          params: {_meta: {
            [CLIENT_CAPABILITIES_META_KEY]: {},
            [CLIENT_INFO_META_KEY]: {name: "oidc-provisioner-test", version: "1"},
            [PROTOCOL_VERSION_META_KEY]: protocolVersion,
          }},
        }),
        headers: {
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "MCP-Protocol-Version": protocolVersion,
          "Mcp-Method": "tools/list",
        },
        method: "POST",
      });
    }));
    expect(responses.map(({status}) => status)).toEqual([200, 403, 403]);
    const operatorResponse = responses[0];
    if (operatorResponse === undefined) throw new Error("Missing Operator response.");
    const payload: unknown = await operatorResponse.json();
    expect(z.object({result: z.object({tools: z.array(z.object({name: z.string()}))})})
      .parse(payload).result.tools.map(({name}) => name).toSorted()).toEqual([
        "project_create", "project_list", "project_set_access", "project_share", "project_sharing",
      ]);
  });

  test("MCP-013-B: an end-user token authenticates once and keeps its own membership", async () => {
    expect.hasAssertions();
    const protectedMetadata = await fetch(
      `${server.baseUrl}/.well-known/oauth-protected-resource/mcp`,
    );
    expect(protectedMetadata.status).toBe(200);
    expect(await protectedMetadata.json()).toMatchObject({
      authorization_servers: [issuer],
      bearer_methods_supported: ["header"],
      resource,
    });

    const authorizationMetadata = await fetch(
      `${server.baseUrl}/.well-known/oauth-authorization-server`,
    );
    expect(authorizationMetadata.status).toBe(200);
    expect(await authorizationMetadata.json()).toMatchObject({
      device_authorization_endpoint: `${issuer}/protocol/openid-connect/auth/device`,
      grant_types_supported: [
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
      ],
      issuer,
    });

    const missing = await mcpDiscovery(null);
    expect(missing.status).toBe(401);
    expect(missing.headers.get("www-authenticate")).toContain(
      `resource_metadata="${resource.replace(
        "/mcp",
        "/.well-known/oauth-protected-resource/mcp",
      )}"`,
    );

    const token = await issueToken({});
    expect((await mcpDiscovery(token)).status).toBe(200);
    // The token carries the profile, so the issuer is never asked for it.
    expect(provider.userInfoRequests()).toBe(0);
    expect((await mcpDiscovery(token)).status).toBe(200);

    expect((await mcpDiscovery(installation.apiToken)).status).toBe(200);
  });

  test("a lean token resolves its profile through userinfo exactly once", async () => {
    expect.hasAssertions();
    const token = await issueToken({profile: false});
    expect((await mcpDiscovery(token)).status).toBe(200);
    expect(provider.userInfoRequests()).toBe(1);

    expect((await mcpDiscovery(token)).status).toBe(200);
    expect(provider.userInfoRequests()).toBe(1);
  });

  test("only this issuer, this algorithm, and these keys are accepted", async () => {
    expect.hasAssertions();
    const otherIssuer = await startProviderBoundary({
      jwk: await exportedJwk(keyId),
    });
    try {
      // A token another issuer signed with the same key material is still a
      // token for another issuer.
      expect((await mcpDiscovery(await issueToken({
        issuer: otherIssuer.issuer,
      }))).status).toBe(401);
    } finally {
      await otherIssuer.close();
    }

    const symmetric = await new SignJWT({azp: "artifact-server"})
      .setProtectedHeader({alg: "HS256", kid: keyId})
      .setIssuer(issuer)
      .setAudience(resource)
      .setIssuedAt()
      .setExpirationTime(Math.floor(Date.now() / 1_000) + 300)
      .setSubject(subject)
      .sign(new TextEncoder().encode("a shared secret is not a signing key"));
    expect((await mcpDiscovery(symmetric)).status).toBe(401);

    const unknownKey = await generateKeyPair("RS256");
    const unknownKid = await new SignJWT({azp: "artifact-server"})
      .setProtectedHeader({alg: "RS256", kid: crypto.randomUUID()})
      .setIssuer(issuer)
      .setAudience(resource)
      .setIssuedAt()
      .setExpirationTime(Math.floor(Date.now() / 1_000) + 300)
      .setSubject(subject)
      .sign(unknownKey.privateKey);
    expect((await mcpDiscovery(unknownKid)).status).toBe(401);

    // A fresh verifier has no cached keys, so the outage is the first thing it
    // meets and must not read as a bad token.
    const coldVerifier = new OidcMcpBearerVerifier({
      audience: resource,
      issuer,
      jwksUri: `${issuer}/protocol/openid-connect/certs`,
    });
    provider.setKeysStatus(503);
    try {
      await expect(verifiedSubject(coldVerifier, await issueToken({})))
        .rejects.toThrow("signing keys");
    } finally {
      provider.setKeysStatus(200);
    }
  });

  test("MCP-013-F: wrong token contracts fail closed and issuer outages stay distinct", async () => {
    expect.hasAssertions();
    expect((await mcpDiscovery(await issueToken({
      audience: "https://attacker.example/mcp",
    }))).status).toBe(401);

    expect((await mcpDiscovery(await issueToken({
      issuer: "https://attacker.example",
    }))).status).toBe(401);

    expect((await mcpDiscovery(await issueToken({
      expiresAt: Math.floor(Date.now() / 1_000) - 60,
    }))).status).toBe(401);

    expect((await mcpDiscovery(await issueToken({subject: null}))).status)
      .toBe(401);

    const untrusted = await generateKeyPair("RS256");
    expect((await mcpDiscovery(await issueToken({
      signingKey: untrusted.privateKey,
    }))).status).toBe(401);

    expect((await mcpDiscovery("not-a-jwt")).status).toBe(401);

    expect((await mcpDiscovery(await issueToken({idToken: true}))).status)
      .toBe(401);

    // An ID token from an issuer that does not mark it with a payload typ,
    // minted for a client whose ID happens to be the MCP URL, still carries
    // claims only an ID token has.
    const idTokenClaims = ["nonce", "at_hash", "c_hash"];
    expect(await discoveryStatuses(idTokenClaims.map((claim) => ({
      extraClaims: {auth_time: Math.floor(Date.now() / 1_000), [claim]: "x"},
      type: "JWT",
    })))).toEqual(idTokenClaims.map(() => 401));

    // Any other explicitly typed JWT from the same issuer is not an access
    // token either.
    const otherTypes = ["logout+jwt", "secevent+jwt", "oauth-id-jag+jwt", "id+jwt"];
    expect(await discoveryStatuses(otherTypes.map((type) => ({type}))))
      .toEqual(otherTypes.map(() => 401));

    provider.setUserInfoStatus(401);
    expect((await mcpDiscovery(await issueToken({profile: false}))).status)
      .toBe(401);
    provider.setUserInfoStatus(503);
    expect((await mcpDiscovery(await issueToken({profile: false}))).status)
      .toBe(500);
  });

  test("the access-token types issuers really send are accepted", async () => {
    expect.hasAssertions();
    // RFC 9068 says at+jwt; Keycloak and many others say JWT or nothing.
    // The first request binds the member, so the rest can run together.
    expect((await mcpDiscovery(await issueToken({}))).status).toBe(200);
    const types = ["at+jwt", "application/at+jwt", "AT+JWT", "JWT"];
    expect(await discoveryStatuses(types.map((type) => ({type}))))
      .toEqual(types.map(() => 200));
  });

  test("an unverified email cannot claim the administrator or link to a member", async () => {
    expect.hasAssertions();
    const intruder = "0b7e7f7c-0000-4000-8000-intruder";

    // On a fresh installation the bootstrap email would admit an administrator.
    expect((await mcpDiscovery(await issueToken({
      emailVerified: null,
      subject: intruder,
    }))).status).toBe(401);
    expect((await mcpDiscovery(await issueToken({
      emailVerified: false,
      subject: intruder,
    }))).status).toBe(401);

    // The real person arrives with a verified address and becomes the member.
    expect((await mcpDiscovery(await issueToken({}))).status).toBe(200);

    // The same unverified address still cannot link to that admitted member.
    expect((await mcpDiscovery(await issueToken({
      emailVerified: null,
      subject: intruder,
    }))).status).toBe(401);

    // A subject that is already bound is known by issuer and subject alone.
    expect((await mcpDiscovery(await issueToken({emailVerified: null})))
      .status).toBe(200);
    expect((await mcpDiscovery(await issueToken({profile: false}))).status)
      .toBe(200);
    expect(provider.userInfoRequests()).toBe(0);
  });

  test("a token that names several audiences is accepted", async () => {
    expect.hasAssertions();
    // Keycloak names account beside the requested audience, so membership of
    // the MCP resource is what grants access.
    expect((await mcpDiscovery(await issueToken({
      audience: [resource, "account"],
    }))).status).toBe(200);
  });

  test("the MCP resource follows the application origin and nothing else opens it", async () => {
    expect.hasAssertions();
    const hosted = await createOidcHostedAuthentication({
      applicationOrigin: "https://staging.artifactserver.test",
      clientId: "artifact-server",
      clientSecret: null,
      issuer,
      scopes: "openid email profile",
    });
    expect(hosted.mcpOAuthResource.resource).toBe(resource);
    expect(hosted.mcpOAuthResource.authorizationServerMetadata)
      .toMatchObject({issuer});
    await expect(verifiedSubject(hosted.externalMcpOAuthVerifier, await
      issueToken({}))).resolves.toBe(subject);
    await expect(verifiedSubject(hosted.externalMcpOAuthVerifier, await
      issueToken({audience: "artifact-server"})))
      .rejects.toThrow("for another resource");
    await expect(verifiedSubject(hosted.externalMcpOAuthVerifier, await
      issueToken({audience: ["account", "https://attacker.example/mcp"]})))
      .rejects.toThrow("for another resource");
    await expect(verifiedSubject(hosted.externalMcpOAuthVerifier, await
      issueToken({idToken: true}))).rejects.toThrow("ID token is not");
    await expect(verifiedSubject(hosted.externalMcpOAuthVerifier, await
      issueToken({clientIdentity: false})))
      .rejects.toThrow("must identify its OAuth client");
  });

  test("hosted OIDC config verifies the API audience and publishes matching metadata", async () => {
    const applicationOrigin = server.baseUrl;
    const port = server.port;
    await server.stop();
    const hosted = await createOidcHostedAuthentication({
      apiJwksUri: `${issuer}/api-jwks`,
      applicationOrigin,
      clientId: "artifact-server",
      clientSecret: null,
      issuer,
      scopes: "openid email profile",
    });
    provider.setKeysStatus(503);
    server = await startTestServer(installation, {
      applicationOrigin,
      apiOAuthResource: hosted.apiOAuthResource,
      bootstrapAdministratorEmail: userEmail,
      externalApiOAuthVerifier: hosted.externalApiOAuthVerifier,
      port,
    });

    const metadata = await fetch(
      `${server.baseUrl}/.well-known/oauth-protected-resource/api`,
    );
    expect(metadata.status).toBe(200);
    expect(await metadata.json()).toMatchObject({
      authorization_servers: [issuer],
      resource: `${applicationOrigin}/api`,
    });

    const accepted = await fetch(`${server.baseUrl}/api/v1/session`, {
      headers: {Authorization: `Bearer ${await issueToken({
        audience: hosted.apiOAuthResource.resource,
      })}`},
    });
    expect(accepted.status).toBe(200);
    const wrongAudience = await fetch(`${server.baseUrl}/api/v1/session`, {
      headers: {Authorization: `Bearer ${await issueToken({})}`},
    });
    expect(wrongAudience.status).toBe(401);
  });

  test("an OIDC MCP upload URL uploads once without exposing the access token", async () => {
    const token = await issueToken({});
    const bytes = new TextEncoder().encode("<!doctype html><title>oidc</title>\n");
    const plan = await callTool(token, "artifact_create_upload", {
      entryPath: "index.html",
      files: [declaredFile("index.html", "text/html", bytes)],
    }, uploadPlanSchema);

    const [file] = plan.files;
    expect(file?.authorization).toBe("short_lived_single_use_upload_url");
    const uploaded = await putPlanFile(plan.files[0]?.uploadUrl, bytes);
    expect(uploaded.status).toBe(200);
    const replayed = await putPlanFile(plan.files[0]?.uploadUrl, bytes);
    expect([400, 404, 409, 410]).toContain(replayed.status);

    const published = await callTool(token, "artifact_commit_upload", {
      idempotencyKey: `oidc-upload-${crypto.randomUUID()}`,
      target: {kind: "new_artifact", name: "OIDC upload"},
      uploadId: plan.uploadId,
    }, publishedVersionSchema);
    expect(published.links.review).toContain("/review");
  });

  test("an OIDC access token cannot open other API routes or the ordinary upload endpoint", async () => {
    const token = await issueToken({});
    const bytes = new TextEncoder().encode("hostile\n");
    const declared = {
      entryPath: "index.html",
      files: [declaredFile("index.html", "text/plain", bytes)],
    };

    // The short-lived upload URL is the only unauthenticated write capability;
    // the rest of the API keeps its API-credential contract.
    const keys = await fetch(`${server.baseUrl}/api/v1/api-keys`, {
      headers: {Authorization: `Bearer ${token}`},
    });
    expect(keys.status).toBe(401);
    const restCreate = await fetch(`${server.baseUrl}/api/v1/uploads`, {
      body: JSON.stringify(declared),
      headers: {Authorization: `Bearer ${token}`, "Content-Type": "application/json"},
      method: "POST",
    });
    expect(restCreate.status).toBe(401);

  });

  async function callTool<Output>(
    token: string,
    name: string,
    parameters: ToolArguments,
    output: z.ZodType<Output>,
  ): Promise<Output> {
    const response = await fetch(`${server.baseUrl}/mcp`, {
      body: JSON.stringify({
        id: crypto.randomUUID(),
        jsonrpc: "2.0",
        method: "tools/call",
        params: {
          _meta: {
            [CLIENT_CAPABILITIES_META_KEY]: {},
            [CLIENT_INFO_META_KEY]: {name: "oidc-auth-test", version: "1"},
            [PROTOCOL_VERSION_META_KEY]: protocolVersion,
          },
          arguments: parameters,
          name,
        },
      }),
      headers: {
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "MCP-Protocol-Version": protocolVersion,
        "Mcp-Method": "tools/call",
        "Mcp-Name": name,
      },
      method: "POST",
    });
    expect(response.status).toBe(200);
    const body = z.object({
      result: z.object({
        isError: z.boolean().optional(),
        structuredContent: z.unknown(),
      }).loose(),
    }).loose().parse(await response.json());
    expect(body.result.isError ?? false).toBe(false);
    return output.parse(body.result.structuredContent);
  }

  /** PUT to the plan's URL path on this test server, whatever its origin. */
  function putPlanFile(
    uploadUrl: string | undefined,
    bytes: Uint8Array,
  ): Promise<Response> {
    if (uploadUrl === undefined) throw new Error("The upload plan has no file.");
    const planned = new URL(uploadUrl);
    return fetch(new URL(`${planned.pathname}${planned.search}`, server.baseUrl), {
      body: Buffer.from(bytes),
      method: "PUT",
    });
  }

  test("without group roles a groups claim, even a malformed one, changes nothing", async () => {
    expect.hasAssertions();
    expect((await mcpDiscovery(await issueToken({groups: ["unrelated"]})))
      .status).toBe(200);
    expect((await mcpDiscovery(await issueToken({groups: "not-a-list"})))
      .status).toBe(200);
    expect(members(installation)).toEqual([expect.objectContaining({
      email: userEmail,
      role: "administrator",
      status: "active",
    })]);
  });

  describe("with issuer group roles", () => {
    beforeEach(async () => {
      // Replace the plain server before anyone has signed in.
      await server.stop();
      const authorizationServer = await loadOidcAuthorizationServer(issuer);
      server = await startTestServer(installation, {
        bootstrapAdministratorEmail: userEmail,
        externalMcpOAuthVerifier: new OidcMcpBearerVerifier({
          audience: resource,
          groupsClaim: "groups",
          issuer,
          jwksUri: authorizationServer.jwksUri,
          userInfoEndpoint: authorizationServer.userInfoEndpoint,
        }),
        groupRolePolicy: {
          seed: [
            {role: "administrator", selector: administratorGroup},
            {role: "member", selector: memberGroup},
          ],
        },
        mcpOAuthResource: {
          authorizationServerMetadata: authorizationServer.metadata,
          resource,
        },
      });
      await storeTestGroupRoles(server, installation, [
        {name: administratorGroup, role: "administrator"},
        {name: memberGroup, role: "member"},
      ]);
      // The last administrator keeps their role; these tests demote one.
      await storeTestKeeper(server, installation);
    });

    test("groups admit a member or an administrator and every later token re-applies them", async () => {
      expect.hasAssertions();
      expect((await mcpDiscovery(await issueToken({groups: [memberGroup]})))
        .status).toBe(200);
      const [admitted] = members(installation);
      expect(admitted).toMatchObject({role: "member", status: "active"});

      // Promotion and demotion follow the groups of each presented token.
      const promotedResponse = await mcpDiscovery(await issueToken({
        groups: [memberGroup, administratorGroup],
      }));
      expect(promotedResponse.status).toBe(200);
      expect(members(installation)).toEqual([
        {...admitted, role: "administrator"},
      ]);
      expect((await mcpDiscovery(await issueToken({groups: [memberGroup]})))
        .status).toBe(200);
      expect(members(installation)).toEqual([{...admitted, role: "member"}]);
    });

    test("a person in no admitted group is refused and their membership deactivated", async () => {
      expect.hasAssertions();
      expect((await mcpDiscovery(await issueToken({
        groups: [administratorGroup],
      }))).status).toBe(200);
      const [admitted] = members(installation);
      expect(admitted).toMatchObject({role: "administrator", status: "active"});

      // Group names compare exactly, so a differently cased group is no group.
      expect((await mcpDiscovery(await issueToken({
        groups: ["Artifact-Admins", "unrelated"],
      }))).status).toBe(401);
      // The last administrator leaves too: the issuer decides who administers.
      expect(members(installation)).toEqual([
        {...admitted, role: "member", status: "inactive"},
      ]);
      expect((await mcpDiscovery(await issueToken({}))).status).toBe(401);

      // Returning to a group restores the same member rather than a new one.
      expect((await mcpDiscovery(await issueToken({groups: [memberGroup]})))
        .status).toBe(200);
      expect(members(installation)).toEqual([
        {...admitted, role: "member", status: "active"},
      ]);
    });

    test("the bootstrap email admits no one outside the groups", async () => {
      expect.hasAssertions();
      // Without a policy this verified bootstrap email would become the first
      // administrator of the empty installation.
      expect((await mcpDiscovery(await issueToken({}))).status).toBe(401);
      expect((await mcpDiscovery(await issueToken({groups: []}))).status)
        .toBe(401);
      expect(members(installation)).toEqual([]);
      // Verified email is still required before any group counts.
      expect((await mcpDiscovery(await issueToken({
        emailVerified: false,
        groups: [administratorGroup],
      }))).status).toBe(401);
      expect(members(installation)).toEqual([]);
    });

    test("a malformed groups claim is refused as a provider failure", async () => {
      expect.hasAssertions();
      expect((await mcpDiscovery(await issueToken({groups: administratorGroup})))
        .status).toBe(500);
      expect((await mcpDiscovery(await issueToken({
        groups: [administratorGroup, 7],
      }))).status).toBe(500);
      expect(members(installation)).toEqual([]);
    });

    test("a lean token takes its groups from userinfo on every call", async () => {
      expect.hasAssertions();
      provider.setUserInfoGroups([administratorGroup]);
      expect((await mcpDiscovery(await issueToken({profile: false}))).status)
        .toBe(200);
      expect(members(installation)).toEqual([
        expect.objectContaining({role: "administrator", status: "active"}),
      ]);
      provider.setUserInfoGroups(null);
      // With userinfo silent, the token's own claim decides.
      expect((await mcpDiscovery(await issueToken({
        groups: [memberGroup],
        profile: false,
      }))).status).toBe(200);
      expect(members(installation)).toEqual([
        expect.objectContaining({role: "member", status: "active"}),
      ]);
      expect(provider.userInfoRequests()).toBe(2);
    });
  });

  async function issueToken(options: {
    readonly audience?: string | string[];
    readonly clientIdentity?: boolean;
    /** `null` leaves the claim out. */
    readonly emailVerified?: boolean | null;
    readonly expiresAt?: number;
    readonly extraClaims?: Readonly<JWTPayload>;
    /** The `groups` claim, malformed shapes included; left out unless given. */
    readonly groups?: readonly (number | string)[] | string;
    readonly idToken?: boolean;
    readonly issuer?: string;
    readonly profile?: boolean;
    readonly signingKey?: CryptoKey;
    readonly subject?: string | null;
    /** The JOSE header `typ`; left out unless given. */
    readonly type?: string;
  }): Promise<string> {
    const claims: JWTPayload = {
      azp: "artifact-server",
      scope: "openid profile email",
    };
    if (options.clientIdentity === false) {
      delete claims["azp"];
      delete claims["client_id"];
    }
    if (options.profile !== false) {
      Object.assign(claims, {
        email: userEmail,
        name: "Artifact Administrator",
        preferred_username: "administrator",
      });
      if (options.emailVerified !== null) {
        claims["email_verified"] = options.emailVerified ?? true;
      }
    }
    if (options.extraClaims !== undefined) {
      Object.assign(claims, options.extraClaims);
    }
    if (options.groups !== undefined) claims["groups"] = options.groups;
    if (options.idToken === true) claims["typ"] = "ID";
    const token = new SignJWT(claims)
      .setProtectedHeader(options.type === undefined
        ? {alg: "RS256", kid: keyId}
        : {alg: "RS256", kid: keyId, typ: options.type})
      .setIssuer(options.issuer ?? issuer)
      .setAudience(options.audience ?? resource)
      .setIssuedAt()
      .setExpirationTime(
        options.expiresAt ?? Math.floor(Date.now() / 1_000) + 300,
      );
    if (options.subject !== null) token.setSubject(options.subject ?? subject);
    return token.sign(options.signingKey ?? privateKey);
  }

  /** Present one token per variant at once; each is judged on its own. */
  async function discoveryStatuses(
    variants: readonly Parameters<typeof issueToken>[0][],
  ): Promise<readonly number[]> {
    const tokens = await Promise.all(variants.map(issueToken));
    const responses = await Promise.all(tokens.map(mcpDiscovery));
    return responses.map((response) => response.status);
  }

  function mcpDiscovery(token: string | null): Promise<Response> {
    const headers = new Headers({
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      "MCP-Protocol-Version": protocolVersion,
      "Mcp-Method": "server/discover",
    });
    if (token !== null) headers.set("Authorization", `Bearer ${token}`);
    return fetch(`${server.baseUrl}/mcp`, {
      body: JSON.stringify({
        id: crypto.randomUUID(),
        jsonrpc: "2.0",
        method: "server/discover",
        params: {
          _meta: {
            [CLIENT_CAPABILITIES_META_KEY]: {},
            [CLIENT_INFO_META_KEY]: {name: "oidc-auth-test", version: "1"},
            [PROTOCOL_VERSION_META_KEY]: protocolVersion,
          },
        },
      }),
      headers,
      method: "POST",
    });
  }
});

type ToolArgument =
  | number
  | string
  | readonly ToolArgument[]
  | {readonly [key: string]: ToolArgument};

interface ToolArguments {
  readonly [key: string]: ToolArgument;
}

const publishedVersionSchema = z.object({
  links: z.object({review: z.string()}).loose(),
}).loose();

const uploadPlanSchema = z.object({
  files: z.array(z.object({
    authorization: z.literal("short_lived_single_use_upload_url"),
    uploadUrl: z.string(),
  }).loose()).min(1),
  uploadId: z.string(),
}).loose();

function declaredFile(manifestPath: string, mediaType: string, bytes: Uint8Array) {
  return {
    mediaType,
    path: manifestPath,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    size: bytes.byteLength,
  };
}

function verifiedSubject(
  verifier: ExternalMcpBearerVerifier,
  token: string,
): Promise<string> {
  return Effect.runPromise(
    verifier.verify(Redacted.make(token)).pipe(
      Effect.map((verified) => verified.subject),
    ),
  );
}

function members(
  installation: TestInstallation,
): readonly z.infer<typeof memberRowSchema>[] {
  const database = new DatabaseSync(
    path.join(installation.dataDirectory, "artifact-server.db"),
    {readOnly: true},
  );
  try {
    return database
      .prepare("SELECT id, email, role, status FROM installation_members ORDER BY created_at")
      .all()
      .map((row) => memberRowSchema.parse(row))
      .filter((row) => row.email !== testKeeperEmail);
  } finally {
    database.close();
  }
}

interface ProviderBoundary {
  readonly issuer: string;
  close(): Promise<void>;
  setKeysStatus(status: number): void;
  setUserInfoGroups(groups: readonly string[] | null): void;
  setUserInfoOrganizations(organizations: JWTPayload["organization"]): void;
  setUserInfoStatus(status: number): void;
  keySetRequests(): number;
  userInfoRequests(): number;
}

async function startProviderBoundary(options: {
  readonly jwk: JWK;
}): Promise<ProviderBoundary> {
  let keysStatus = 200;
  let userInfoGroups: readonly string[] | null = null;
  let userInfoOrganizations: JWTPayload["organization"] = undefined;
  let keySetRequestCount = 0;
  let userInfoRequestCount = 0;
  let userInfoStatus = 200;
  let issuer = "";
  const provider = createServer((request, response) => {
    if (request.url === `${realmPath}/.well-known/openid-configuration`) {
      response.setHeader("Content-Type", "application/json");
      response.end(JSON.stringify(discoveryDocument(issuer)));
      return;
    }
    if (request.url === `${realmPath}/protocol/openid-connect/certs`) {
      keySetRequestCount += 1;
      if (keysStatus !== 200) {
        response.statusCode = keysStatus;
        response.end();
        return;
      }
      response.setHeader("Content-Type", "application/json");
      response.end(JSON.stringify({keys: [options.jwk]}));
      return;
    }
    if (request.url === `${realmPath}/api-jwks`) {
      response.setHeader("Content-Type", "application/json");
      response.end(JSON.stringify({keys: [options.jwk]}));
      return;
    }
    if (request.url === `${realmPath}/protocol/openid-connect/userinfo`) {
      userInfoRequestCount += 1;
      if (userInfoStatus !== 200) {
        response.statusCode = userInfoStatus;
        response.end();
        return;
      }
      if (request.headers.authorization?.startsWith("Bearer ") !== true) {
        response.statusCode = 401;
        response.end();
        return;
      }
      response.setHeader("Content-Type", "application/json");
      const profile: JWTPayload = {
        email: userEmail,
        email_verified: true,
        family_name: "Administrator",
        given_name: "Artifact",
        sub: subject,
      };
      if (userInfoGroups !== null) profile["groups"] = userInfoGroups;
      if (userInfoOrganizations !== undefined) profile["organization"] = userInfoOrganizations;
      response.end(JSON.stringify(profile));
      return;
    }
    response.statusCode = 404;
    response.end();
  });
  await listen(provider);
  const address = provider.address();
  if (address === null || Predicate.isString(address)) {
    throw new Error("The OIDC test boundary did not bind a TCP port.");
  }
  issuer = `http://127.0.0.1:${address.port}${realmPath}`;
  return {
    close: () => close(provider),
    issuer,
    setKeysStatus: (status) => {
      keysStatus = status;
    },
    setUserInfoGroups: (groups) => {
      userInfoGroups = groups;
    },
    setUserInfoOrganizations: (organizations) => {
      userInfoOrganizations = organizations;
    },
    setUserInfoStatus: (status) => {
      userInfoStatus = status;
    },
    keySetRequests: () => keySetRequestCount,
    userInfoRequests: () => userInfoRequestCount,
  };
}

async function exportedJwk(keyId: string): Promise<JWK> {
  const keys = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(keys.publicKey);
  return {...publicJwk, alg: "RS256", kid: keyId, use: "sig"};
}

function discoveryDocument(issuer: string) {
  return {
    authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
    code_challenge_methods_supported: ["S256"],
    device_authorization_endpoint: `${issuer}/protocol/openid-connect/auth/device`,
    grant_types_supported: [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:device_code",
    ],
    issuer,
    jwks_uri: `${issuer}/protocol/openid-connect/certs`,
    registration_endpoint: `${issuer}/clients-registrations/openid-connect`,
    response_types_supported: ["code"],
    scopes_supported: ["openid", "profile", "email"],
    token_endpoint: `${issuer}/protocol/openid-connect/token`,
    userinfo_endpoint: `${issuer}/protocol/openid-connect/userinfo`,
  };
}

type DiscoveryDocument = ReturnType<typeof discoveryDocument>;

function documentResponse(document: DiscoveryDocument): Response {
  return new Response(JSON.stringify(document), {
    headers: {"Content-Type": "application/json"},
    status: 200,
  });
}

function listen(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
}

function close(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => error === undefined ? resolve() : reject(error));
  });
}

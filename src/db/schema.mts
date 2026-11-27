import type { ColumnType, Generated, GeneratedAlways } from 'kysely'

import type { SecretPurpose } from '../encryption/secretCipher.mjs'

/**
 * The qPanel database schema as Kysely sees it: one table type per table of `qpanel-db-setup/migrations`, in the
 * `qpanel` schema. Where this file and a migration disagree, the migration wins: fix this file.
 *
 * Keys are camelCase because `createDatabase` installs Kysely's `CamelCasePlugin` (snake_case in SQL, camelCase in
 * TypeScript) and `WithSchemaPlugin('qpanel')` (`"qpanel"."admin"`, never a bare `"admin"`).
 *
 * How a column maps (what `pg` hands back, which `createPool` configures):
 * - `timestamptz` is a `Date`.
 * - `date` is the calendar date as the string `YYYY-MM-DD` (`createPool` keeps `pg` from turning it into a `Date` at
 *   local midnight, which shifts the day under any time zone but the server's).
 * - `bigint` is a `string`: a JS number cannot hold every value.
 * - `bytea` is a `Buffer`; `citext` and `inet` are strings; `text[]` is a `string[]`.
 * - `jsonb` is read as an object and written as JSON text, which is what `pg` needs to tell an object from an array.
 * - A column with a default (ids, timestamps, flags, identity) is `Generated<>` and optional on insert. A nullable one
 *   is optional on insert without it.
 *
 * `qpanel.kysely_migration` and `qpanel.kysely_migration_lock` are not here: the app role cannot read them.
 */

/** The PostgreSQL schema that holds every qPanel table. */
export const DATABASE_SCHEMA = 'qpanel'

/** The values of the `qpanel.environment` enum. */
export const ENVIRONMENTS = ['development', 'testing', 'staging', 'production'] as const

export type Environment = (typeof ENVIRONMENTS)[number]

/** The values of the `qpanel.db_engine` enum. */
export const DB_ENGINES = ['mongodb', 'redis', 'postgres', 'mysql'] as const

export type DbEngine = (typeof DB_ENGINES)[number]

/** The values of the `qpanel.db_topology` enum. */
export const DB_TOPOLOGIES = ['standalone', 'replica_set', 'sharded', 'cluster', 'sentinel'] as const

export type DbTopology = (typeof DB_TOPOLOGIES)[number]

/** `jsonb NOT NULL DEFAULT '{}'`: an object when read, JSON text when written, optional on insert. */
type JsonObjectColumn = ColumnType<Record<string, unknown>, string | undefined, string>

/** `id uuid PRIMARY KEY DEFAULT uuidv7()`. */
type Id = Generated<string>

/** `created_at` and `updated_at timestamptz NOT NULL DEFAULT now()`; a trigger refreshes `updated_at`. */
type Timestamp = Generated<Date>

export interface AdminTable {
  /** Always 1: the table holds one row, ever (`CHECK (id = 1)`). */
  id: Generated<number>
  email: string
  passwordHash: string
  passwordChangedAt: Timestamp
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface SecretTable {
  id: Id
  purpose: SecretPurpose
  ciphertext: Buffer
  iv: Buffer
  authTag: Buffer
  wrappedDek: Buffer
  keyVersion: number
  rotatedAt: Date | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface AuditEventTable {
  /** `bigint GENERATED ALWAYS AS IDENTITY`: never inserted, read as a string. */
  id: GeneratedAlways<string>
  occurredAt: Generated<Date>
  action: string
  entityType: string | null
  entityId: string | null
  ip: string | null
  userAgent: string | null
  detail: JsonObjectColumn
}

export interface RegistrarTable {
  id: Id
  name: string
  websiteUrl: string | null
  iconMime: string | null
  iconBytes: Buffer | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface ClientTable {
  id: Id
  legalName: string
  tradingName: string | null
  /** Partita IVA. */
  vatNumber: string | null
  /** Codice fiscale. */
  taxCode: string | null
  addressLine: string | null
  postalCode: string | null
  city: string | null
  province: string | null
  countryCode: string | null
  email: string | null
  phone: string | null
  /** Italian certified email (PEC). */
  pec: string | null
  /** Italian e-invoicing recipient code (codice SDI). */
  sdiCode: string | null
  billingEmail: string | null
  billingAddressLine: string | null
  billingPostalCode: string | null
  billingCity: string | null
  billingProvince: string | null
  billingCountryCode: string | null
  iban: string | null
  contactName: string | null
  contactPhone: string | null
  contactEmail: string | null
  archivedAt: Date | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface ClientNoteTable {
  id: Id
  idClient: string
  body: string
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface DomainTable {
  id: Id
  /** The A-label, lower case (`citext`). */
  name: string
  idRegistrar: string
  idClient: string
  /** A calendar date, `YYYY-MM-DD`. */
  expiresOn: string
  annualFeeCents: number
  currency: Generated<string>
  autoRenew: Generated<boolean>
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface SubdomainTable {
  id: Id
  idDomain: string
  label: string
  environment: Environment | null
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface ServiceTable {
  id: Id
  idSubdomain: string
  name: string
  port: number | null
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface DatacenterTable {
  id: Id
  name: string
  provider: string | null
  region: string | null
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface DbInstanceTable {
  id: Id
  engine: DbEngine
  name: string
  version: string | null
  topology: DbTopology
  replicaSetName: string | null
  /** `null` means the instance is shared by every environment. */
  environment: Environment | null
  tls: Generated<boolean>
  srvHost: string | null
  params: JsonObjectColumn
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface DbInstanceNodeTable {
  id: Id
  idDbInstance: string
  idDatacenter: string
  host: string
  port: number
  nodeRole: string | null
  position: Generated<number>
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface DbAccountTable {
  id: Id
  idDbInstance: string
  username: string
  /** MongoDB's `authSource`. */
  authDatabase: string | null
  /** MySQL's host part of `'user'@'host'`; `'%'` by default. */
  hostPattern: string | null
  roles: Generated<string[]>
  idSecret: string | null
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface AppDatabaseTable {
  id: Id
  idDbInstance: string
  /** A database name, or for Redis a database index or key prefix. */
  name: string
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface AppDatabaseUserTable {
  id: Id
  idAppDatabase: string
  username: string
  hostPattern: string | null
  roles: Generated<string[]>
  idSecret: string | null
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface SubdomainAppDatabaseTable {
  idSubdomain: string
  idAppDatabaseUser: string
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** Every table the application role can reach, by its camelCase name. */
export interface Database {
  admin: AdminTable
  secret: SecretTable
  auditEvent: AuditEventTable
  registrar: RegistrarTable
  client: ClientTable
  clientNote: ClientNoteTable
  domain: DomainTable
  subdomain: SubdomainTable
  service: ServiceTable
  datacenter: DatacenterTable
  dbInstance: DbInstanceTable
  dbInstanceNode: DbInstanceNodeTable
  dbAccount: DbAccountTable
  appDatabase: AppDatabaseTable
  appDatabaseUser: AppDatabaseUserTable
  subdomainAppDatabase: SubdomainAppDatabaseTable
}

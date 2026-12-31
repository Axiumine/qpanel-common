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
 * - `bytea` is a `Buffer`; `citext` and `inet` are strings; `text[]` and `inet[]` are `string[]`.
 * - `jsonb` is read as an object and written as JSON text, which is what `pg` needs to tell an object from an array.
 * - A column with a default (ids, timestamps, flags, identity) is `Generated<>` and optional on insert. A nullable one
 *   is optional on insert without it.
 *
 * `qpanel.kysely_migration` and `qpanel.kysely_migration_lock` are not here: the app role cannot read them.
 */

/** The PostgreSQL schema that holds every qPanel table. */
export const DATABASE_SCHEMA = 'qpanel'

/**
 * The id of the one admin, as text: what `createSession` takes as `adminId` and what every session hash, index key and audit
 * row stores, because a Redis hash value is a string. ⚠️ **It is `'1'` because `admin.id` is `CHECK (id = 1)`**: the table is a
 * singleton, one row ever, so the id is a constant and no service reads it from the database to know it. The column is a number
 * (`AdminTable.id`): `Number(ADMIN_ID)` is the value to compare it with.
 */
export const ADMIN_ID = '1'

/** The values of the `qpanel.environment` enum. */
export const ENVIRONMENTS = ['development', 'testing', 'staging', 'production'] as const

export type Environment = (typeof ENVIRONMENTS)[number]

/** The values of the `qpanel.db_engine` enum. */
export const DB_ENGINES = ['mongodb', 'redis', 'postgres', 'mysql', 'neo4j', 'qdrant'] as const

export type DbEngine = (typeof DB_ENGINES)[number]

/** The values of the `qpanel.db_topology` enum. */
export const DB_TOPOLOGIES = ['standalone', 'replica_set', 'sharded', 'cluster', 'sentinel'] as const

export type DbTopology = (typeof DB_TOPOLOGIES)[number]

/**
 * The values of the `qpanel.invoice_frequency` enum: how often a domain or a service is invoiced. The price of an item
 * is the amount of each invoice (EUR 10 invoiced `monthly` is 10 a month), and `one_off` is invoiced once.
 */
export const INVOICE_FREQUENCIES = ['monthly', 'quarterly', 'semiannual', 'annual', 'one_off'] as const

export type InvoiceFrequency = (typeof INVOICE_FREQUENCIES)[number]

/** The values of the `qpanel.domain_kind` enum: a public domain, or a LAN website on the owner's own network (ADR-111). */
export const DOMAIN_KINDS = ['public', 'lan'] as const

export type DomainKind = (typeof DOMAIN_KINDS)[number]

/** The values of the `qpanel.disk_technology` enum: what a disk of a server is. */
export const DISK_TECHNOLOGIES = ['hdd', 'sata', 'nvme'] as const

export type DiskTechnology = (typeof DISK_TECHNOLOGIES)[number]

/** The values of the `qpanel.cpu_kind` enum: whether a server's CPUs are virtual or physical. */
export const CPU_KINDS = ['virtual', 'physical'] as const

export type CpuKind = (typeof CPU_KINDS)[number]

/** The values of the `qpanel.currency` enum, the currencies a server's monthly price can be in: each has two decimals. */
export const CURRENCIES = ['eur', 'usd', 'gbp', 'chf'] as const

export type Currency = (typeof CURRENCIES)[number]

/** The values of the `qpanel.raid_kind` enum: who runs a RAID group, a controller or the operating system. */
export const RAID_KINDS = ['hardware', 'software'] as const

export type RaidKind = (typeof RAID_KINDS)[number]

/** The values of the `qpanel.raid_level` enum. */
export const RAID_LEVELS = ['raid0', 'raid1', 'raid5', 'raid6', 'raid10', 'raid50', 'raid60'] as const

export type RaidLevel = (typeof RAID_LEVELS)[number]

/** How many months one renewal of a server can cover (`server_renewal_months_allowed`). */
export const SERVER_RENEWAL_MONTHS = [1, 2, 4, 6, 12, 24, 36, 48] as const

export type ServerRenewalMonths = (typeof SERVER_RENEWAL_MONTHS)[number]

/**
 * The values of the `qpanel.ssh_key_kind` enum: a private key file, a FIDO2 security key (a passkey: `sk-ssh-ed25519` or
 * `sk-ecdsa`), or a key whose public half a certificate authority signed.
 */
export const SSH_KEY_KINDS = ['key', 'security_key', 'certificate'] as const

export type SshKeyKind = (typeof SSH_KEY_KINDS)[number]

/** The values of the `qpanel.service_credential_kind` enum: what a stored login of a service is for. */
export const SERVICE_CREDENTIAL_KINDS = ['control_panel', 'sftp', 'ftp', 'api_key', 'other'] as const

export type ServiceCredentialKind = (typeof SERVICE_CREDENTIAL_KINDS)[number]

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

/**
 * The pending change of the admin's email: one row at most, by its key. `db/emailChange` writes, reads and deletes it, and is
 * what a service uses.
 */
export interface EmailChangeTable {
  /** The admin's id, so 1: the primary key, and the reason there is one pending change. */
  idAdmin: Generated<number>
  /** SHA-256 of the mailed token, lower-case hex. */
  tokenDigest: string
  oldEmail: string
  newEmail: string
  /** `admin.password_changed_at` when the change was requested. */
  passwordChangedAt: Date
  /** `admin.updated_at` when the change was requested. */
  adminUpdatedAt: Date
  expiresAt: Date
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
  /**
   * `timestamptz NOT NULL DEFAULT now()`: when the **value** last changed. `updatedAt` cannot say: a trigger bumps it on every
   * update, and the master-key re-wrap updates every row. Only a new value (a password created or changed) writes this column;
   * a re-wrap never does.
   */
  valueChangedAt: Timestamp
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

/** The note the admin keeps on a page of the panel: one per page at most. */
export interface PageNoteTable {
  /** The page's path, starting with `/`, and the primary key. */
  page: string
  /** Never empty: an emptied note is deleted. */
  body: string
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface DomainTable {
  id: Id
  /** The A-label, lower case (`citext`). */
  name: string
  /**
   * Defaults to `public`. A `lan` row is a LAN website: no registrar, expiry date, price, invoicing or auto renewal, and a
   * client or none. A `public` row has every one of the six columns below that can be `null`
   * (`domain_public_is_complete`, `domain_lan_is_not_billed`).
   */
  kind: Generated<DomainKind>
  idRegistrar: string | null
  idClient: string | null
  /** A calendar date, `YYYY-MM-DD`. */
  expiresOn: string | null
  /**
   * The amount of each invoice, in euro cents (EUR is the only currency, ADR-019): a domain at EUR 15 a year is 1500.
   * `CHECK (price_cents >= 0)`.
   */
  priceCents: number | null
  /** Defaults to `annual`: a LAN website is inserted with `null`. */
  invoiceFrequency: Generated<InvoiceFrequency | null>
  /** Days to pay an invoice, `0` to `365`; defaults to 30: a LAN website is inserted with `null`. */
  paymentTermsDays: Generated<number | null>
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
  /** The server the service runs on, or `null`. */
  idServer: string | null
  /**
   * The address the service listens on: `localhost`, an IPv4 or an IPv6 address, or `null`. Set only with `idServer`
   * (`service_host_requires_server`). A server, a host and a port that are all set are unique together, `localhost` counting
   * as `127.0.0.1`.
   */
  host: string | null
  /** An `http` or `https` address without user name or password (`isServiceUrl` of `catalogues/service`), or `null`. */
  url: string | null
  /** The version of the software, 1 to 100 characters (`isServiceVersion`), or `null`. */
  version: string | null
  /** Where the source is, without a password (`isRepositoryUrl`), or `null`. */
  repositoryUrl: string | null
  /**
   * The three billing columns are all `null` or all set (`service_billing_all_or_none`): a service with no price is not
   * invoiced on its own. Same meaning as on `DomainTable`.
   */
  priceCents: number | null
  invoiceFrequency: InvoiceFrequency | null
  paymentTermsDays: number | null
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** A provider of datacenters, of the list kept in the settings. Its name is unique ignoring case (`citext`). */
export interface DatacenterProviderTable {
  id: Id
  name: string
  websiteUrl: string | null
  username: string | null
  /** The password: a `secret` row of this provider alone, deleted with it. `null` when it has none. */
  idSecret: string | null
  /** `image/png`, `image/jpeg`, `image/webp` or `image/svg+xml`, set with `logoBytes` or not at all. At most 128 KB. */
  logoMime: string | null
  logoBytes: Buffer | null
  /** The colour of the provider's datacenters on the map, `#rrggbb` in lower case, or `null` for the map's own. */
  color: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

export interface DatacenterTable {
  id: Id
  name: string
  /** The provider of the list kept in the settings, or `null`. */
  idDatacenterProvider: string | null
  region: string | null
  /** The name OpenStreetMap gives the place, set with `latitude` and `longitude` or not at all. A datacenter has `region` or this. */
  geoRegion: string | null
  latitude: number | null
  longitude: number | null
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** Where the datacenter map was last left: one row per admin, so one at most. */
export interface DatacenterMapViewTable {
  /** The admin's id, so 1: the primary key. */
  idAdmin: Generated<number>
  latitude: number
  longitude: number
  /** The zoom level of the map, 0 to 19. */
  zoom: number
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** Where the map of one datacenter was last left, on its page: one row per datacenter at most. */
export interface DatacenterDetailMapViewTable {
  /** The datacenter, and the primary key. */
  idDatacenter: string
  latitude: number
  longitude: number
  /** The zoom level of the map, 0 to 19. */
  zoom: number
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** A machine in a datacenter that services run on. */
export interface ServerTable {
  id: Id
  idDatacenter: string
  /** Unique within its datacenter, ignoring case (`citext`). */
  name: string
  notes: string | null
  /** Public addresses of each family, 32 at most, none by default (`inet[]`, read as strings in canonical form). */
  publicIpv4: Generated<string[]>
  publicIpv6: Generated<string[]>
  /** Private addresses of each family, under the same rules. */
  privateIpv4: Generated<string[]>
  privateIpv6: Generated<string[]>
  /** Floating addresses, of either family, under the same rules. */
  floatingIps: Generated<string[]>
  /** The model of the machine, 1 to 100 characters. */
  model: string | null
  /** Whether the CPUs are virtual or physical, when known. */
  cpuKind: CpuKind | null
  /** The one CPU model of the machine, 1 to 100 characters. */
  cpuModel: string | null
  /** The virtual CPUs of a virtual one, the sockets of a physical one. More than zero when known, like `ramGb`. */
  cpuCount: number | null
  /** The cores and the threads of each socket, more than zero: a physical CPU has both, and `cpuCount` too; no other has them. */
  cpuCores: number | null
  cpuThreads: number | null
  ramGb: number | null
  /** What a month of the server costs, in hundredths of `monthlyPriceCurrency`. */
  monthlyPriceCents: number | null
  /** One of `CURRENCIES`, `eur` unless said otherwise. */
  monthlyPriceCurrency: Generated<Currency>
  /** One of `SERVER_RENEWAL_MONTHS`. */
  renewalMonths: number | null
  /** The day it renews, `YYYY-MM-DD`: `renewalMonths` count from it. */
  renewalDate: string | null
  /** The ISO image the server was installed from. */
  idIsoImage: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** One RAID group of a server, listed in the order of `position` (from 0). */
export interface ServerRaidGroupTable {
  id: Id
  idServer: string
  position: number
  kind: RaidKind
  level: RaidLevel
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** One disk of a server. `position` (from 0) orders it within its RAID group, or among the server's disks that are in none. */
export interface ServerDiskTable {
  id: Id
  idServer: string
  /** A group of the same server (the writer's rule), or null for a disk that is in none. */
  idRaidGroup: string | null
  position: number
  sizeGb: number
  technology: DiskTechnology
  /** 1 to 100 characters. */
  model: string | null
  /** The PCIe generation of an NVMe disk, more than zero; no other disk has one. */
  nvmeGen: number | null
  /** The link speed of a SATA disk in megabits a second, more than zero; no other disk has one. */
  sataSpeedMbps: number | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** One network card of a server. */
export interface ServerNetworkCardTable {
  id: Id
  idServer: string
  position: number
  /** How many ports it has, more than zero, each of `speedMbps` megabits a second. */
  ports: number
  speedMbps: number
  /** 1 to 100 characters. */
  model: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** An ISO image of the list kept in the settings. Its name is unique ignoring case (`citext`). */
export interface IsoImageTable {
  id: Id
  name: string
  /** `image/png`, `image/jpeg`, `image/webp` or `image/svg+xml`, set with `imageBytes` or not at all. At most 128 KB. */
  imageMime: string | null
  imageBytes: Buffer | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** A GPU model of the list kept in the settings. Its name is unique ignoring case (`citext`). */
export interface GpuTable {
  id: Id
  name: string
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** The GPUs of one model in a server, one row per model at most, listed in the order of `position` (from 0). */
export interface ServerGpuTable {
  id: Id
  idServer: string
  /** A model a server has cannot be deleted. */
  idGpu: string
  position: number
  /** How many of the model the server has, more than zero. */
  quantity: number
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** The reverse DNS name of a public address of a server: one row per address at most, none for an address without one. */
export interface ServerReverseDnsTable {
  id: Id
  idServer: string
  /** One of the server's public addresses, a public IPv6 with its prefix length if it has one. */
  address: string
  name: string
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** Where a server's SSH daemon answers: one row per server at most (ADR-039). */
export interface SshAccessTable {
  idServer: string
  /** A DNS name, an IPv4 address or an IPv6 address, bare. */
  host: string
  port: Generated<number>
  /** The ports to knock before connecting, in order, each `<port>/<tcp|udp>`; empty for none (`parseKnockPort`). */
  knockSequence: Generated<string[]>
  /** The ports to knock after the session, in order; empty without `knockSequence`. */
  knockCloseSequence: Generated<string[]>
  /** The pause between two knocks, `0` to `60000`; `null` without `knockSequence`. */
  knockDelayMs: number | null
  /** How long the knocked port stays open, `1` to `86400`; `null` without `knockSequence`. */
  knockOpenSeconds: number | null
  /** The SSH user of another server this one is reached through (`ProxyJump`), or `null`. */
  idJumpUser: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** Another address of a server's SSH daemon. `SshAccessTable.host` stays the main one. */
export interface SshAddressTable {
  id: Id
  idServer: string
  /** The address's place among its server's, `0` to `7`. Unique within its server, checked at the end of the transaction. */
  position: number
  /** Unique within its server. */
  label: string
  /** A DNS name, an IPv4 address or an IPv6 address, bare. */
  host: string
  port: Generated<number>
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** A host key a server answers with. A server has any number of them, none twice. */
export interface SshHostKeyTable {
  id: Id
  idServer: string
  /** One line, `<type> <base64>`, without a comment. */
  publicKey: string
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** A key shared by many SSH users. Its columns mean what `SshKeyTable`'s do. */
export interface SshIdentityTable {
  id: Id
  /** Unique. */
  label: string
  kind: SshKeyKind
  publicKey: string | null
  certificate: string | null
  location: string | null
  idPrivateKeySecret: string | null
  idPassphraseSecret: string | null
  idPinSecret: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** Which SSH users hold which shared keys: one row per pair, no `id`. */
export interface SshUserIdentityTable {
  idSshUser: string
  idSshIdentity: string
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** A login of a service: its control panel, its FTP or SFTP account, an API key. */
export interface ServiceCredentialTable {
  id: Id
  idService: string
  kind: ServiceCredentialKind
  /** Unique within its service. */
  label: string
  url: string | null
  username: string | null
  /** The password or the key: a `secret` row of this credential alone, deleted with it. */
  idSecret: string
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** A reminder of a domain's expiry that was mailed: one row per domain, expiry date and threshold. */
export interface DomainReminderTable {
  id: Id
  idDomain: string
  /** A calendar date, `YYYY-MM-DD`: the expiry the reminder was about. */
  expiresOn: string
  /** The threshold it was sent for, over 0. */
  daysBefore: number
  sentAt: Timestamp
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** An account of a server's operating system (ADR-110), a list apart from its SSH users. */
export interface ServerSystemUserTable {
  id: Id
  idServer: string
  /** Unique within its server, case included. */
  username: string
  /** The shell the account runs, `/bin/bash`, or none recorded. */
  shell: string | null
  notes: string | null
  idPasswordSecret: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** An account that logs in to a server over SSH. A server has any number of them. */
export interface SshUserTable {
  id: Id
  idServer: string
  /** Unique within its server, case included. */
  username: string
  createdAt: Timestamp
  updatedAt: Timestamp
}

/**
 * A way to log in of an SSH user (ADR-043), with what that way alone uses. A user has one at least and eight at most, any one of
 * them enough.
 */
export interface SshLoginTable {
  id: Id
  idSshUser: string
  /** The way's place among its user's, `0` first. Unique within its user, checked at the end of the transaction. */
  position: number
  /** Its methods in order joined with commas, as sshd's `AuthenticationMethods` writes them: `publickey,password` (`parseSshLogin`). */
  methods: string
  /** The password this way asks for, which `sudo` usually asks too. */
  idPasswordSecret: string | null
  /** What answers this way's interactive prompt: a TOTP seed or recovery codes. */
  idOtpSecret: string | null
  notes: string | null
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** A key of an SSH user. A user has any number of them. */
export interface SshKeyTable {
  id: Id
  idSshUser: string
  kind: SshKeyKind
  /** Unique within its user. */
  label: string
  publicKey: string | null
  /** The signed certificate, of a `certificate` key only. */
  certificate: string | null
  /** Where the private key file is on the machine that connects, or where the security key is kept. */
  location: string | null
  /** The private key file; for a security key, its key handle file. */
  idPrivateKeySecret: string | null
  idPassphraseSecret: string | null
  /** The FIDO2 PIN, of a `security_key` only. */
  idPinSecret: string | null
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
  /**
   * The environments the instance serves: at least one, none twice. A `text[]` and not an array of the enum, which `pg` would
   * hand back as one string; the table's check constraints keep the values to `ENVIRONMENTS`.
   */
  environments: Environment[]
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
  /** The server the node runs on, in that datacenter. `null` only for a node written before a node named one. */
  idServer: string | null
  nodeRole: string | null
  position: Generated<number>
  createdAt: Timestamp
  updatedAt: Timestamp
}

/** One thing a node listens on, listed in the order of `position` (from 0). */
export interface DbInstanceNodeAddressTable {
  id: Id
  idDbInstanceNode: string
  position: number
  /** A host name or an IP literal. `null` for the server's default address. */
  host: string | null
  /** `null` for the engine's default port. */
  port: number | null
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
  authDatabase: string | null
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
  emailChange: EmailChangeTable
  secret: SecretTable
  auditEvent: AuditEventTable
  registrar: RegistrarTable
  client: ClientTable
  clientNote: ClientNoteTable
  pageNote: PageNoteTable
  domain: DomainTable
  subdomain: SubdomainTable
  service: ServiceTable
  datacenter: DatacenterTable
  datacenterDetailMapView: DatacenterDetailMapViewTable
  datacenterMapView: DatacenterMapViewTable
  datacenterProvider: DatacenterProviderTable
  server: ServerTable
  serverRaidGroup: ServerRaidGroupTable
  serverDisk: ServerDiskTable
  isoImage: IsoImageTable
  gpu: GpuTable
  serverGpu: ServerGpuTable
  serverNetworkCard: ServerNetworkCardTable
  serverReverseDns: ServerReverseDnsTable
  sshAccess: SshAccessTable
  sshUser: SshUserTable
  serverSystemUser: ServerSystemUserTable
  sshLogin: SshLoginTable
  sshKey: SshKeyTable
  sshAddress: SshAddressTable
  sshHostKey: SshHostKeyTable
  sshIdentity: SshIdentityTable
  sshUserIdentity: SshUserIdentityTable
  serviceCredential: ServiceCredentialTable
  domainReminder: DomainReminderTable
  dbInstance: DbInstanceTable
  dbInstanceNode: DbInstanceNodeTable
  dbInstanceNodeAddress: DbInstanceNodeAddressTable
  dbAccount: DbAccountTable
  appDatabase: AppDatabaseTable
  appDatabaseUser: AppDatabaseUserTable
  subdomainAppDatabase: SubdomainAppDatabaseTable
}

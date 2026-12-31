import type { Insertable, Selectable, Updateable } from 'kysely'
import { describe, expect, expectTypeOf, it } from 'vitest'

import {
  ADMIN_ID,
  CPU_KINDS,
  type CpuKind,
  CURRENCIES,
  type Currency,
  type Database,
  DATABASE_SCHEMA,
  DB_ENGINES,
  DB_TOPOLOGIES,
  type DbEngine,
  type DbTopology,
  DISK_TECHNOLOGIES,
  type DiskTechnology,
  DOMAIN_KINDS,
  type DomainKind,
  type Environment,
  ENVIRONMENTS,
  INVOICE_FREQUENCIES,
  type InvoiceFrequency,
  RAID_KINDS,
  RAID_LEVELS,
  SERVER_RENEWAL_MONTHS,
  SERVICE_CREDENTIAL_KINDS,
  type ServiceCredentialKind,
  SSH_KEY_KINDS,
  type SshKeyKind
} from '../src/db/schema.mts'

describe('the enums of the database', () => {
  it('names the schema qpanel', () => {
    expect(DATABASE_SCHEMA).toBe('qpanel')
  })

  it('names the one admin: the text of the id that CHECK (id = 1) allows', () => {
    expect(ADMIN_ID).toBe('1')
    expect(Number(ADMIN_ID)).toBe(1)
    expectTypeOf<typeof ADMIN_ID>().toEqualTypeOf<'1'>()
  })

  it('lists the environments in the order of the qpanel.environment enum', () => {
    expect(ENVIRONMENTS).toEqual(['development', 'testing', 'staging', 'production'])
  })

  it('lists the engines in the order of the qpanel.db_engine enum', () => {
    expect(DB_ENGINES).toEqual(['mongodb', 'redis', 'postgres', 'mysql', 'neo4j', 'qdrant'])
  })

  it('lists the topologies in the order of the qpanel.db_topology enum', () => {
    expect(DB_TOPOLOGIES).toEqual(['standalone', 'replica_set', 'sharded', 'cluster', 'sentinel'])
  })

  it('lists the invoice frequencies in the order of the qpanel.invoice_frequency enum', () => {
    expect(INVOICE_FREQUENCIES).toEqual(['monthly', 'quarterly', 'semiannual', 'annual', 'one_off'])
  })

  it('lists the domain kinds in the order of the qpanel.domain_kind enum', () => {
    expect(DOMAIN_KINDS).toEqual(['public', 'lan'])
    expectTypeOf<DomainKind>().toEqualTypeOf<'public' | 'lan'>()
    expectTypeOf<Selectable<Database['domain']>['kind']>().toEqualTypeOf<DomainKind>()
  })

  it('lists the disk technologies in the order of the qpanel.disk_technology enum', () => {
    expect(DISK_TECHNOLOGIES).toEqual(['hdd', 'sata', 'nvme'])
  })

  it('lists the CPU kinds in the order of the qpanel.cpu_kind enum', () => {
    expect(CPU_KINDS).toEqual(['virtual', 'physical'])
  })

  it('lists the currencies in the order of the qpanel.currency enum', () => {
    expect(CURRENCIES).toEqual(['eur', 'usd', 'gbp', 'chf'])
  })

  it('lists the RAID kinds and levels in the order of the qpanel.raid_kind and qpanel.raid_level enums', () => {
    expect(RAID_KINDS).toEqual(['hardware', 'software'])
    expect(RAID_LEVELS).toEqual(['raid0', 'raid1', 'raid5', 'raid6', 'raid10', 'raid50', 'raid60'])
  })

  it('lists the renewal periods of a server', () => {
    expect(SERVER_RENEWAL_MONTHS).toEqual([1, 2, 4, 6, 12, 24, 36, 48])
  })

  it('lists the SSH key kinds in the order of the qpanel.ssh_key_kind enum', () => {
    expect(SSH_KEY_KINDS).toEqual(['key', 'security_key', 'certificate'])
    expectTypeOf<SshKeyKind>().toEqualTypeOf<'key' | 'security_key' | 'certificate'>()
  })

  it('lists the credential kinds in the order of the qpanel.service_credential_kind enum', () => {
    expect(SERVICE_CREDENTIAL_KINDS).toEqual(['control_panel', 'sftp', 'ftp', 'api_key', 'other'])
    expectTypeOf<ServiceCredentialKind>().toEqualTypeOf<'control_panel' | 'sftp' | 'ftp' | 'api_key' | 'other'>()
  })

  it('derives the union types from the constants', () => {
    expectTypeOf<Environment>().toEqualTypeOf<'development' | 'testing' | 'staging' | 'production'>()
    expectTypeOf<DbEngine>().toEqualTypeOf<'mongodb' | 'redis' | 'postgres' | 'mysql' | 'neo4j' | 'qdrant'>()
    expectTypeOf<DbTopology>().toEqualTypeOf<'standalone' | 'replica_set' | 'sharded' | 'cluster' | 'sentinel'>()
    expectTypeOf<InvoiceFrequency>().toEqualTypeOf<'monthly' | 'quarterly' | 'semiannual' | 'annual' | 'one_off'>()
  })
})

/** Kysely's `Insertable` is an intersection of two mapped types: flatten it so an exact object type can be compared. */
type Flat<T> = { [K in keyof T]: T[K] }

describe('the Database type', () => {
  it('has one camelCase key per table of the migrations', () => {
    expectTypeOf<keyof Database>().toEqualTypeOf<
      | 'admin'
      | 'secret'
      | 'auditEvent'
      | 'registrar'
      | 'client'
      | 'clientNote'
      | 'pageNote'
      | 'domain'
      | 'subdomain'
      | 'service'
      | 'datacenter'
      | 'datacenterDetailMapView'
      | 'datacenterMapView'
      | 'datacenterProvider'
      | 'server'
      | 'serverRaidGroup'
      | 'serverDisk'
      | 'isoImage'
      | 'gpu'
      | 'serverGpu'
      | 'serverNetworkCard'
      | 'serverReverseDns'
      | 'dbInstance'
      | 'dbInstanceNode'
      | 'dbInstanceNodeAddress'
      | 'dbAccount'
      | 'appDatabase'
      | 'appDatabaseUser'
      | 'subdomainAppDatabase'
      | 'sshAccess'
      | 'sshUser'
      | 'serverSystemUser'
      | 'sshLogin'
      | 'sshKey'
      | 'sshAddress'
      | 'sshHostKey'
      | 'sshIdentity'
      | 'sshUserIdentity'
      | 'serviceCredential'
      | 'domainReminder'
      | 'emailChange'
    >()
  })

  it('reads a row with timestamps as Date, bytea as Buffer and the enums as their unions', () => {
    expectTypeOf<Selectable<Database['secret']>>().toEqualTypeOf<{
      id: string
      purpose:
        | 'db_account.password'
        | 'app_database_user.password'
        | 'ssh_user.password'
        | 'ssh_user.otp'
        | 'ssh_key.private_key'
        | 'ssh_key.passphrase'
        | 'ssh_key.pin'
        | 'service_credential.secret'
        | 'ssh_identity.private_key'
        | 'ssh_identity.passphrase'
        | 'ssh_identity.pin'
        | 'datacenter_provider.password'
        | 'system_user.password'
      ciphertext: Buffer
      iv: Buffer
      authTag: Buffer
      wrappedDek: Buffer
      keyVersion: number
      rotatedAt: Date | null
      valueChangedAt: Date
      createdAt: Date
      updatedAt: Date
    }>()
    expectTypeOf<Selectable<Database['dbInstance']>['engine']>().toEqualTypeOf<DbEngine>()
    expectTypeOf<Selectable<Database['dbInstance']>['topology']>().toEqualTypeOf<DbTopology>()
    expectTypeOf<Selectable<Database['dbInstance']>['environments']>().toEqualTypeOf<Environment[]>()
    expectTypeOf<Selectable<Database['subdomain']>['environment']>().toEqualTypeOf<Environment | null>()
  })

  it('reads the bigint identity as a string, the jsonb columns as objects and a date as its text', () => {
    expectTypeOf<Selectable<Database['auditEvent']>['id']>().toEqualTypeOf<string>()
    expectTypeOf<Selectable<Database['auditEvent']>['detail']>().toEqualTypeOf<Record<string, unknown>>()
    expectTypeOf<Selectable<Database['dbInstance']>['params']>().toEqualTypeOf<Record<string, unknown>>()
    expectTypeOf<Selectable<Database['domain']>['expiresOn']>().toEqualTypeOf<string | null>()
  })

  it('leaves out of an insert the ids, the timestamps and every column that has a default', () => {
    expectTypeOf<Flat<Insertable<Database['dbInstanceNode']>>>().toEqualTypeOf<{
      id?: string | undefined
      idDbInstance: string
      idDatacenter: string
      idServer?: string | null
      nodeRole?: string | null
      position?: number | undefined
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
    expectTypeOf<Flat<Insertable<Database['dbInstanceNodeAddress']>>>().toEqualTypeOf<{
      id?: string | undefined
      idDbInstanceNode: string
      position: number
      host?: string | null
      port?: number | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
    expectTypeOf<Flat<Insertable<Database['domain']>>>().toEqualTypeOf<{
      id?: string | undefined
      name: string
      kind?: DomainKind | undefined
      idRegistrar?: string | null
      idClient?: string | null
      expiresOn?: string | null
      priceCents?: number | null
      invoiceFrequency?: InvoiceFrequency | null | undefined
      paymentTermsDays?: number | null | undefined
      autoRenew?: boolean | undefined
      notes?: string | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
    expectTypeOf<Insertable<Database['dbAccount']>['roles']>().toEqualTypeOf<string[] | undefined>()
    expectTypeOf<Selectable<Database['appDatabaseUser']>['authDatabase']>().toEqualTypeOf<string | null>()
    expectTypeOf<Insertable<Database['admin']>['id']>().toEqualTypeOf<number | undefined>()
  })

  it('types the date a secret value last changed as a timestamp with a default: read as a Date, optional on insert', () => {
    expectTypeOf<Selectable<Database['secret']>['valueChangedAt']>().toEqualTypeOf<Date>()
    expectTypeOf<Insertable<Database['secret']>['valueChangedAt']>().toEqualTypeOf<Date | undefined>()
    expectTypeOf<Updateable<Database['secret']>['valueChangedAt']>().toEqualTypeOf<Date | undefined>()
  })

  it('prices a domain in euro cents with a frequency and payment terms, and has no currency', () => {
    expectTypeOf<Selectable<Database['domain']>['priceCents']>().toEqualTypeOf<number | null>()
    expectTypeOf<Selectable<Database['domain']>['invoiceFrequency']>().toEqualTypeOf<InvoiceFrequency | null>()
    expectTypeOf<Selectable<Database['domain']>['paymentTermsDays']>().toEqualTypeOf<number | null>()
    expectTypeOf<Selectable<Database['domain']>>().not.toHaveProperty('currency')
    expectTypeOf<Selectable<Database['domain']>>().not.toHaveProperty('annualFeeCents')
  })

  it('makes the price, the frequency and the payment terms of a service optional, and leaves them out of an insert', () => {
    expectTypeOf<Flat<Insertable<Database['service']>>>().toEqualTypeOf<{
      id?: string | undefined
      idSubdomain: string
      name: string
      port?: number | null
      idServer?: string | null
      host?: string | null
      url?: string | null
      version?: string | null
      repositoryUrl?: string | null
      priceCents?: number | null
      invoiceFrequency?: InvoiceFrequency | null
      paymentTermsDays?: number | null
      notes?: string | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
    expectTypeOf<Selectable<Database['service']>['priceCents']>().toEqualTypeOf<number | null>()
    expectTypeOf<Selectable<Database['service']>['invoiceFrequency']>().toEqualTypeOf<InvoiceFrequency | null>()
    expectTypeOf<Selectable<Database['service']>['paymentTermsDays']>().toEqualTypeOf<number | null>()
    expectTypeOf<Selectable<Database['service']>['url']>().toEqualTypeOf<string | null>()
    expectTypeOf<Selectable<Database['service']>['version']>().toEqualTypeOf<string | null>()
    expectTypeOf<Selectable<Database['service']>['repositoryUrl']>().toEqualTypeOf<string | null>()
  })

  it('names a server by its datacenter and a name, and leaves the notes out of an insert', () => {
    expectTypeOf<Flat<Insertable<Database['server']>>>().toEqualTypeOf<{
      id?: string | undefined
      idDatacenter: string
      name: string
      notes?: string | null
      publicIpv4?: string[] | undefined
      publicIpv6?: string[] | undefined
      privateIpv4?: string[] | undefined
      privateIpv6?: string[] | undefined
      floatingIps?: string[] | undefined
      model?: string | null
      cpuKind?: CpuKind | null
      cpuModel?: string | null
      cpuCount?: number | null
      cpuCores?: number | null
      cpuThreads?: number | null
      ramGb?: number | null
      monthlyPriceCents?: number | null
      monthlyPriceCurrency?: Currency | undefined
      renewalMonths?: number | null
      renewalDate?: string | null
      idIsoImage?: string | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
    expectTypeOf<Selectable<Database['service']>['idServer']>().toEqualTypeOf<string | null>()
    expectTypeOf<Selectable<Database['service']>['host']>().toEqualTypeOf<string | null>()
  })

  it('requires only the name of a GPU model, and counts the GPUs of each model in a server', () => {
    expectTypeOf<Flat<Insertable<Database['gpu']>>>().toEqualTypeOf<{
      id?: string | undefined
      name: string
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
    expectTypeOf<Flat<Insertable<Database['serverGpu']>>>().toEqualTypeOf<{
      id?: string | undefined
      idServer: string
      idGpu: string
      position: number
      quantity: number
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
  })

  it('requires the place, the size and the technology of a disk, and the ports and the speed of a network card', () => {
    expectTypeOf<Flat<Insertable<Database['serverDisk']>>>().toEqualTypeOf<{
      id?: string | undefined
      idServer: string
      idRaidGroup?: string | null
      position: number
      sizeGb: number
      technology: DiskTechnology
      model?: string | null
      nvmeGen?: number | null
      sataSpeedMbps?: number | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
    expectTypeOf<Flat<Insertable<Database['serverNetworkCard']>>>().toEqualTypeOf<{
      id?: string | undefined
      idServer: string
      position: number
      ports: number
      speedMbps: number
      model?: string | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
  })

  it('requires the server, the address and the name of a reverse DNS', () => {
    expectTypeOf<Flat<Insertable<Database['serverReverseDns']>>>().toEqualTypeOf<{
      id?: string | undefined
      idServer: string
      address: string
      name: string
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
  })

  it('requires only the name of a datacenter provider, keeps its password by id, and a datacenter names one or none', () => {
    expectTypeOf<Flat<Insertable<Database['datacenterProvider']>>>().toEqualTypeOf<{
      id?: string | undefined
      name: string
      websiteUrl?: string | null
      username?: string | null
      idSecret?: string | null
      logoMime?: string | null
      logoBytes?: Buffer | null
      color?: string | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
    expectTypeOf<Selectable<Database['datacenter']>['idDatacenterProvider']>().toEqualTypeOf<string | null>()
    expectTypeOf<Selectable<Database['datacenter']>>().not.toHaveProperty('provider')
  })

  it('gives a server one SSH address, whose port and knock sequences have defaults', () => {
    expectTypeOf<Flat<Insertable<Database['sshAccess']>>>().toEqualTypeOf<{
      idServer: string
      host: string
      port?: number | undefined
      knockSequence?: string[] | undefined
      knockCloseSequence?: string[] | undefined
      knockDelayMs?: number | null
      knockOpenSeconds?: number | null
      idJumpUser?: string | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
  })

  it('requires the server and the name of an SSH user, and keeps nothing of how they log in', () => {
    expectTypeOf<Flat<Insertable<Database['sshUser']>>>().toEqualTypeOf<{
      id?: string | undefined
      idServer: string
      username: string
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
  })

  it('requires the server and the name of a system user, its shell, note and password being optional', () => {
    expectTypeOf<Flat<Insertable<Database['serverSystemUser']>>>().toEqualTypeOf<{
      id?: string | undefined
      idServer: string
      username: string
      shell?: string | null
      notes?: string | null
      idPasswordSecret?: string | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
  })

  it('requires the user, the place and the methods of a way to log in, and keeps its secrets by id', () => {
    expectTypeOf<Flat<Insertable<Database['sshLogin']>>>().toEqualTypeOf<{
      id?: string | undefined
      idSshUser: string
      position: number
      methods: string
      idPasswordSecret?: string | null
      idOtpSecret?: string | null
      notes?: string | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
  })

  it('requires the user, the kind and the label of an SSH key, and keeps its secrets by id', () => {
    expectTypeOf<Flat<Insertable<Database['sshKey']>>>().toEqualTypeOf<{
      id?: string | undefined
      idSshUser: string
      kind: SshKeyKind
      label: string
      publicKey?: string | null
      certificate?: string | null
      location?: string | null
      idPrivateKeySecret?: string | null
      idPassphraseSecret?: string | null
      idPinSecret?: string | null
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
  })

  it('writes a jsonb column as text, and never lets an insert name the identity column', () => {
    expectTypeOf<Insertable<Database['dbInstance']>['params']>().toEqualTypeOf<string | undefined>()
    expectTypeOf<Updateable<Database['dbInstance']>['params']>().toEqualTypeOf<string | undefined>()
    expectTypeOf<Insertable<Database['auditEvent']>['detail']>().toEqualTypeOf<string | undefined>()
    expectTypeOf<Insertable<Database['auditEvent']>>().not.toHaveProperty('id')
    expectTypeOf<Updateable<Database['auditEvent']>>().not.toHaveProperty('id')
  })

  it('requires the two keys of the link table and nothing else', () => {
    expectTypeOf<Flat<Insertable<Database['subdomainAppDatabase']>>>().toEqualTypeOf<{
      idSubdomain: string
      idAppDatabaseUser: string
      createdAt?: Date | undefined
      updatedAt?: Date | undefined
    }>()
  })

  it('lets an update change any column a user can write, and keeps the types of a select in an update', () => {
    expectTypeOf<Updateable<Database['client']>['archivedAt']>().toEqualTypeOf<Date | null | undefined>()
    expectTypeOf<Updateable<Database['service']>['port']>().toEqualTypeOf<number | null | undefined>()
  })
})

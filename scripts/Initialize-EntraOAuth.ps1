#Requires -Version 7.2
<#
.SYNOPSIS
    Provision two dedicated, single-tenant Entra app registrations and a
    principal-specific ITFlow MCP read grant. Run in a fresh PowerShell session.
.DESCRIPTION
    Requires Microsoft.Graph.Authentication and an authorized administrator.
    This deliberately refuses to adopt existing registrations by display name.
    It does not provision secrets, application permissions, or tenant-wide
    consent for the ChatGPT client. It does not enable ITFlow write permissions.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory)]
    [guid]$TenantId,

    [Parameter(Mandatory)]
    [guid]$OperatorObjectId,

    [Parameter(Mandatory)]
    [uri]$ResourceUri,

    [Parameter(Mandatory)]
    [uri]$CallbackUri,

    [ValidateLength(1, 100)]
    [ValidateNotNullOrEmpty()]
    [string]$NamePrefix = 'ITFlow MCP'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($TenantId -eq [guid]::Empty -or $OperatorObjectId -eq [guid]::Empty) {
    throw 'TenantId and OperatorObjectId must be nonempty GUIDs.'
}
if (-not $ResourceUri.IsAbsoluteUri -or $ResourceUri.Scheme -ne 'https' -or
    $ResourceUri.AbsolutePath -cne '/mcp' -or $ResourceUri.Query -or
    $ResourceUri.Fragment -or $ResourceUri.UserInfo) {
    throw 'ResourceUri must be the exact HTTPS /mcp URL with no query or fragment.'
}
if (-not $CallbackUri.IsAbsoluteUri -or $CallbackUri.Scheme -ne 'https' -or
    $CallbackUri.Host -cne 'chatgpt.com' -or $CallbackUri.Query -or
    $CallbackUri.Fragment -or $CallbackUri.UserInfo -or
    ($CallbackUri.AbsolutePath -cne '/connector_platform_oauth_redirect' -and
     $CallbackUri.AbsolutePath -cnotmatch '^/connector/oauth/[A-Za-z0-9_-]+$')) {
    throw 'CallbackUri must be the exact ChatGPT connector OAuth callback shown in the client UI.'
}
$resource = $ResourceUri.AbsoluteUri
$callback = $CallbackUri.AbsoluteUri
$apiName = "$NamePrefix API"
$clientName = "$NamePrefix - ChatGPT"
$target = "$TenantId / operator $OperatorObjectId / $resource"
if (-not $PSCmdlet.ShouldProcess($target, "Create $apiName and $clientName, assign the operator and grant delegated read access")) {
    return
}

Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

function Invoke-GraphRequest {
    param(
        [Parameter(Mandatory)][ValidateSet('GET','POST','PATCH')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [hashtable]$Body
    )
    $request = @{
        Method = $Method
        Uri = 'https://graph.microsoft.com/v1.0/' + $Path.TrimStart('/')
        OutputType = 'PSObject'
        ErrorAction = 'Stop'
    }
    if ($PSBoundParameters.ContainsKey('Body')) {
        $request.Body = $Body | ConvertTo-Json -Depth 20 -Compress
        $request.ContentType = 'application/json'
    }
    Invoke-MgGraphRequest @request
}

function Assert-NewApplicationName {
    param([Parameter(Mandatory)][string]$DisplayName)
    $filter = [uri]::EscapeDataString("displayName eq '$($DisplayName.Replace("'","''"))'")
    $result = Invoke-GraphRequest -Method GET -Path ('applications?$filter=' + $filter + '&$select=id,appId,displayName')
    if (@($result.value).Count -ne 0) {
        throw "Application '$DisplayName' already exists. Review it in Entra rather than creating or modifying a duplicate."
    }
}

function New-OperatorServicePrincipal {
    param([Parameter(Mandatory)][guid]$ApplicationId)
    $sp = Invoke-GraphRequest -Method POST -Path 'servicePrincipals' -Body @{
        appId = $ApplicationId.ToString()
        appRoleAssignmentRequired = $true
    }
    if (-not $sp.id) { throw 'Service principal creation did not return an ID.' }
    $sp
}

function Grant-OperatorAssignment {
    param([Parameter(Mandatory)][guid]$ServicePrincipalId)
    $assignment = Invoke-GraphRequest -Method POST -Path "servicePrincipals/$ServicePrincipalId/appRoleAssignedTo" -Body @{
        principalId = $OperatorObjectId.ToString()
        resourceId = $ServicePrincipalId.ToString()
        appRoleId = [guid]::Empty.ToString()
    }
    if (-not $assignment.id) { throw 'Assignment creation did not return an ID.' }
}

$existingContext = Get-MgContext
if ($existingContext) {
    throw 'A Microsoft Graph session is already active. Run this script in a fresh PowerShell process to avoid cross-tenant changes.'
}
$connected = $false
$apiApp = $null
$clientApp = $null
try {
    # These delegated Graph permissions are for the provisioning session only.
    # They are NOT added to either of the new ITFlow app registrations.
    $scopes = @(
        'Application.ReadWrite.All',
        'AppRoleAssignment.ReadWrite.All',
        'DelegatedPermissionGrant.ReadWrite.All',
        'User.ReadBasic.All'
    )
    Connect-MgGraph -TenantId $TenantId.ToString() -Scopes $scopes -ContextScope Process -NoWelcome
    $connected = $true
    $context = Get-MgContext
    if ([guid]$context.TenantId -ne $TenantId -or $context.AuthType -ne 'Delegated') {
        throw 'Microsoft Graph context is not a delegated session in the explicitly selected tenant.'
    }

    $operator = Invoke-GraphRequest -Method GET -Path ("users/$OperatorObjectId" + '?$select=id,userPrincipalName')
    if ([guid]$operator.id -ne $OperatorObjectId) { throw 'Operator object validation failed.' }
    Write-Verbose "Verified operator $($operator.userPrincipalName) in tenant $TenantId."
    Assert-NewApplicationName -DisplayName $apiName
    Assert-NewApplicationName -DisplayName $clientName

    $readScopeId = [guid]::NewGuid().ToString()
    $writeScopeId = [guid]::NewGuid().ToString()
    $apiApp = Invoke-GraphRequest -Method POST -Path 'applications' -Body @{
        displayName = $apiName
        signInAudience = 'AzureADMyOrg'
        identifierUris = @($resource)
        api = @{
            requestedAccessTokenVersion = 2
            oauth2PermissionScopes = @(
                @{
                    id = $readScopeId; value = 'itflow.read'; isEnabled = $true; type = 'Admin'
                    adminConsentDisplayName = 'Read ITFlow records'
                    adminConsentDescription = 'Read authorized ITFlow records through the MCP server.'
                    userConsentDisplayName = 'Read ITFlow records'
                    userConsentDescription = 'Read authorized ITFlow records through the MCP server.'
                },
                @{
                    id = $writeScopeId; value = 'itflow.write'; isEnabled = $true; type = 'Admin'
                    adminConsentDisplayName = 'Modify ITFlow records'
                    adminConsentDescription = 'Modify records through explicitly allowed ITFlow MCP tools.'
                    userConsentDisplayName = 'Modify ITFlow records'
                    userConsentDescription = 'Modify records through explicitly allowed ITFlow MCP tools.'
                }
            )
        }
    }
    if (-not $apiApp.appId) { throw 'Resource application creation did not return an application ID.' }
    Write-Verbose "Resource app created: $($apiApp.appId)"
    $apiSp = New-OperatorServicePrincipal -ApplicationId $apiApp.appId

    $clientApp = Invoke-GraphRequest -Method POST -Path 'applications' -Body @{
        displayName = $clientName
        signInAudience = 'AzureADMyOrg'
        publicClient = @{ redirectUris = @($callback) }
        requiredResourceAccess = @(
            @{
                resourceAppId = $apiApp.appId
                resourceAccess = @(@{ id = $readScopeId; type = 'Scope' })
            }
        )
    }
    if (-not $clientApp.appId) { throw 'Client application creation did not return an application ID.' }
    Write-Verbose "OAuth client app created: $($clientApp.appId)"
    $clientSp = New-OperatorServicePrincipal -ApplicationId $clientApp.appId

    Grant-OperatorAssignment -ServicePrincipalId $apiSp.id
    Grant-OperatorAssignment -ServicePrincipalId $clientSp.id

    $grant = Invoke-GraphRequest -Method POST -Path 'oauth2PermissionGrants' -Body @{
        clientId = $clientSp.id
        resourceId = $apiSp.id
        consentType = 'Principal'
        principalId = $OperatorObjectId.ToString()
        scope = 'itflow.read'
    }
    if (-not $grant.id) { throw 'Delegated grant creation did not return an ID.' }

    # Read back the exact registrations, assignment restrictions and consent.
    $apiCheck = Invoke-GraphRequest -Method GET -Path "applications/$($apiApp.id)"
    $clientCheck = Invoke-GraphRequest -Method GET -Path "applications/$($clientApp.id)"
    $apiSpCheck = Invoke-GraphRequest -Method GET -Path "servicePrincipals/$($apiSp.id)"
    $clientSpCheck = Invoke-GraphRequest -Method GET -Path "servicePrincipals/$($clientSp.id)"
    $grantCheck = Invoke-GraphRequest -Method GET -Path "oauth2PermissionGrants/$($grant.id)"
    $apiAssignments = Invoke-GraphRequest -Method GET -Path "servicePrincipals/$($apiSp.id)/appRoleAssignedTo"
    $clientAssignments = Invoke-GraphRequest -Method GET -Path "servicePrincipals/$($clientSp.id)/appRoleAssignedTo"

    if ($apiCheck.signInAudience -ne 'AzureADMyOrg' -or
        $apiCheck.api.requestedAccessTokenVersion -ne 2 -or
        @($apiCheck.identifierUris).Count -ne 1 -or $apiCheck.identifierUris[0] -cne $resource -or
        $clientCheck.signInAudience -ne 'AzureADMyOrg' -or
        @($clientCheck.publicClient.redirectUris).Count -ne 1 -or $clientCheck.publicClient.redirectUris[0] -cne $callback -or
        -not $apiSpCheck.appRoleAssignmentRequired -or -not $clientSpCheck.appRoleAssignmentRequired -or
        @($apiAssignments.value).Count -ne 1 -or [guid]$apiAssignments.value[0].principalId -ne $OperatorObjectId -or
        @($clientAssignments.value).Count -ne 1 -or [guid]$clientAssignments.value[0].principalId -ne $OperatorObjectId -or
        $grantCheck.scope -cne 'itflow.read' -or $grantCheck.consentType -ne 'Principal' -or
        [guid]$grantCheck.principalId -ne $OperatorObjectId -or
        [guid]$grantCheck.clientId -ne [guid]$clientSp.id -or
        [guid]$grantCheck.resourceId -ne [guid]$apiSp.id) {
        throw 'Readback failed. Review the new applications and grants before connecting.'
    }

    [pscustomobject]@{
        TenantId = $TenantId.ToString()
        Operator = $operator.userPrincipalName
        ResourceApplicationId = $apiApp.appId
        OAuthClientApplicationId = $clientApp.appId
        CallbackUri = $callback
        GrantedScopes = @('itflow.read')
        Environment = [ordered]@{
            MCP_AUTH_MODE = 'oauth'
            MCP_API_KEY = ''
            MCP_OAUTH_PROVIDER = 'entra'
            MCP_OAUTH_RESOURCE = $resource
            MCP_OAUTH_TENANT_ID = $TenantId.ToString()
            MCP_OAUTH_AUDIENCE = $apiApp.appId
            MCP_OAUTH_CLIENT_ID = $clientApp.appId
            MCP_OAUTH_OPERATOR_OBJECT_ID = $OperatorObjectId.ToString()
            MCP_ALLOWED_HOSTS = "$($ResourceUri.Authority),$($ResourceUri.Host):$($ResourceUri.Port)"
            MCP_TOOL_PERMISSIONS = 'read'
        }
    }
}
catch {
    # Do not automatically delete or alter directory objects after a partial
    # failure. Report their identifiers so an administrator can reconcile safely.
    if ($apiApp) { Write-Warning "Resource application created: $($apiApp.appId) (object $($apiApp.id))" }
    if ($clientApp) { Write-Warning "Client application created: $($clientApp.appId) (object $($clientApp.id))" }
    throw
}
finally {
    if ($connected) { Disconnect-MgGraph | Out-Null }
}

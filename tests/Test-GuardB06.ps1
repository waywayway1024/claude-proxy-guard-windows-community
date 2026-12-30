. "$PSScriptRoot\GuardB05Fixture.ps1"
. "$src\Guard-Update.ps1"
$utf=[Text.UTF8Encoding]::new($false,$true)
$counts=@{cases=0;errors=0}
function Check-Receipt([string]$label,[bool]$allow){
    $counts.cases++
    $startup=(Read-Status)
    $broker=(Read-GuardOwnedState $dir $iso).Status
    $update=$false
    try{$gate=Open-GuardUpdateLock $box;$gate.Dispose();$update=$true}
    catch{if($_.Exception.Message -notmatch 'complete manual unlock receipt'){throw}}
    $want=if($allow){'Ready'}else{'LOCKDOWN'}
    if($startup -cne $want -or $broker -cne $want -or $update -ne $allow){
        $counts.errors++
        "MISMATCH $label expected=$want startup=$startup broker=$broker update=$update"
    }else{"PASS $label $want"}
}
New-Fixture
try{
    Set-Locked
    Invoke-Recovery
    Check-Receipt 'real writer' $true
    $json=[IO.File]::ReadAllText($statePath)
    $record=$json|ConvertFrom-Json
    $id=$record.UnlockReceipt.Id
    $offset=$record.UnlockReceipt.Offset
    $log=[IO.File]::ReadAllBytes($events)
    $prefix=[byte[]]$log[0..($offset-1)]
    $one='{"Type":"ManualUnlockVerified","Result":{"UnlockId":"'+$id+'","Status":"PendingCommit"}}'
    $two='{"Type":"ManuallyUnlocked","Result":{"UnlockId":"'+$id+'","Status":"Ready"}}'
    $pair=$one+[char]10+$two+[char]10
    function Set-Pair([string]$text){
        [IO.File]::WriteAllBytes($events,[byte[]]($prefix+$utf.GetBytes($text)))
    }
    foreach($index in 0,1){
        foreach($field in 'Type','UnlockId','Status'){
            foreach($value in '[]','true','false','null','123','{}','single','multi','missing'){
                $lines=@($one,$two)
                $pattern='"'+$field+'":"([^"]+)"'
                $m=[regex]::Match($lines[$index],$pattern)
                Assert-Test $m.Success 'field pattern'
                $str=$m.Groups[1].Value
                $raw=switch($value){
                    single {'["'+$str+'"]'}
                    multi {'["'+$str+'","'+$str+'"]'}
                    default {$value}
                }
                $replacement=if($value -eq 'missing'){'"Other":0'}else{'"'+$field+'":'+$raw}
                $lines[$index]=$lines[$index].Replace($m.Value,$replacement)
                Set-Pair (($lines -join [char]10)+[char]10)
                Check-Receipt "event$index.$field.$value" $false
            }
        }
    }
    foreach($v in 'true','[]'){
        $bad='{"Type":'+$v+',"Result":{"Status":'+$v+',"UnlockId":'+$v+'}}'
        Set-Pair ($bad+[char]10+$bad+[char]10)
        Check-Receipt "both.$v" $false
    }
    Set-Pair $pair
    foreach($key in 'Id','Offset'){
        $literal=if($key -eq 'Id'){'"'+$id+'"'}else{[string]$offset}
        $values=@('true','false','null','{}','[]',('['+$literal+']'),('['+$literal+','+$literal+']'))
        if($key -eq 'Offset'){$values+=@(('"'+$offset+'"'),($offset.ToString()+'.0'),'-1','9223372036854775807')}
        $seq=0
        foreach($bad in $values){
            $seq++
            $mutant=$json.Replace(('"'+$key+'":'+$literal),('"'+$key+'":'+$bad))
            Assert-Test ($mutant -cne $json) 'mutate'
            [IO.File]::WriteAllText($statePath,$mutant)
            Check-Receipt "receipt.$key.$seq" $false
        }
    }
    [IO.File]::WriteAllText($statePath,$json)
    Set-Pair ("["+$one+"]"+[char]10+$two+[char]10)
    Check-Receipt 'array event' $false
    Set-Pair ($pair.Replace('"Result":{','"Result":[{').Replace('}}','}]}'))
    Check-Receipt 'nested result array' $false
    Set-Pair ([string][char]10+[char]10+$pair)
    Check-Receipt 'double separator' $false
    Set-Pair ('x'+$pair)
    $shifted=$json.Replace(('"Offset":'+$offset),('"Offset":'+($offset+1)))
    [IO.File]::WriteAllText($statePath,$shifted)
    Check-Receipt 'offset inside a line' $false
    [IO.File]::WriteAllText($statePath,$json)
    Set-Pair ($two+[char]10+$one+[char]10)
    Check-Receipt 'wrong order' $false
    Set-Pair ($pair.TrimEnd())
    Check-Receipt 'no final LF' $false
    Set-Pair ([char]10+$pair)
    Check-Receipt 'preserved separator' $true
    Set-Pair ($pair.Replace([string][char]10,[Environment]::NewLine))
    Check-Receipt 'CRLF' $true
    foreach($n in 0,1,1024,8192){
        [IO.File]::WriteAllBytes($events,[byte[]]($prefix+$utf.GetBytes($pair)+[byte[]]::new($n)+255))
        Check-Receipt "invalid byte after pair +$n" $true
    }
    foreach($pos in 8,($one.Length+12)){
        $bytes=$utf.GetBytes($pair);$bytes[$pos]=255
        [IO.File]::WriteAllBytes($events,[byte[]]($prefix+$bytes))
        Check-Receipt "invalid byte within pair $pos" $false
    }
    foreach($len in 4095,4096,4097){
        Set-Pair ($one.PadRight($len)+[char]10+$two+[char]10)
        Check-Receipt "LF byte offset $len" $true
    }
    foreach($len in 4095,4096,4097,65536,65537){
        $line=$one.Replace('{"Type"','{"Extra":"","Type"')
        $line=$line.Replace('""',('"'+('验'*($len-$line.Length))+'"'))
        Assert-Test ($line.Length -eq $len) 'length'
        Set-Pair ($line+[char]10+$two+[char]10)
        Check-Receipt "UTF8 length $len" ($len -le 65536)
    }
    [IO.File]::WriteAllBytes($events,$log)
    Check-Receipt 'restored writer' $true
    "cases=$($counts.cases) mismatches=$($counts.errors)"
    Assert-Test (!$counts.errors) 'receipt mismatch'
}finally{Clear-Fixture}

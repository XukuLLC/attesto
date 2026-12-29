# Start the Node.js worker pool ONCE, owned by this process, before ExUnit runs.
#
# `NodeJS.start_link/1` links the pool to whichever process calls it. Started
# lazily from inside a test, the pool is therefore linked to that test's
# process and dies with it, leaving the registered name briefly pointing at a
# dead pid - so the next test's `ensure_started!/0` sees `{:error,
# {:already_started, pid}}`, treats it as success, and then crashes on
# `:gen_server.call` with "no process". Owning it here instead means it is
# alive for the whole run, and every later `ensure_started!/0` is a genuine
# no-op.
#
# Guarded on availability so a machine without Node (or without the JS deps
# installed) still runs the rest of the suite; the parity modules self-skip.
case Attesto.Test.NodeBridge.availability() do
  :ok -> Attesto.Test.NodeBridge.ensure_started!()
  {:skip, _reason} -> :ok
end

# The experimental HPKE suites need ML-KEM in `:crypto` (`:hpke_seal`) and,
# for anything that uses a private key, ML-KEM seed import (`:hpke_open`).
# Exclude what the running release cannot do.
hpke_excludes =
  for {tag, operation} <- [hpke_seal: :seal, hpke_open: :open],
      not Enum.all?(Attesto.HPKE.kems(), &Attesto.HPKE.supported?(&1, operation)),
      do: tag

# The experimental composite ML-DSA JWS suite needs ML-DSA with a context
# string and seed key generation in `:crypto` (OTP 29.2).
composite_excludes =
  if Enum.all?(Attesto.JWS.CompositeMLDSA.algorithms(), &Attesto.JWS.CompositeMLDSA.supported?/1),
    do: [],
    else: [:composite_mldsa]

ExUnit.start(exclude: [:fuzz | hpke_excludes ++ composite_excludes])

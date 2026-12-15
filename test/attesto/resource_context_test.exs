defmodule Attesto.ResourceContextTest do
  use ExUnit.Case, async: true

  alias Attesto.ResourceContext

  test "splits verified scope claims on ASCII spaces and drops empty elements" do
    assert ResourceContext.scopes(%{"scope" => "a b"}) == ["a", "b"]
    assert ResourceContext.scopes(%{"scope" => " a  b "}) == ["a", "b"]
    assert ResourceContext.scopes(%{"scope" => " "}) == []
  end

  for scope <- ["a\tb", "a\nb", "a\rb", "a b\"c", "a b\\c", "a café"] do
    test "returns no grants for a malformed scope claim: #{inspect(scope)}" do
      assert ResourceContext.scopes(%{"scope" => unquote(scope)}) == []
    end
  end

  test "preserves an already parsed list" do
    assert ResourceContext.scopes(["a", "b"]) == ["a", "b"]
  end

  test "returns no grants for a list-valued or missing claim" do
    assert ResourceContext.scopes(%{"scope" => ["a", "b"]}) == []
    assert ResourceContext.scopes(%{}) == []
  end
end

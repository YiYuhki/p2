package portal

import (
	"context"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// redisPrefix returns a unique key prefix and removes every key under it
// when the test ends.
func redisPrefix(t *testing.T, rdb *redis.Client) string {
	t.Helper()
	prefix := "test-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		ctx := context.Background()
		keys, _ := rdb.Keys(ctx, prefix+":*").Result()
		if len(keys) > 0 {
			rdb.Del(ctx, keys...)
		}
	})
	return prefix
}

func TestRedisTicketsAndCodes(t *testing.T) {
	addr := os.Getenv("SECMAIL_TEST_REDIS")
	if addr == "" {
		t.Skip("SECMAIL_TEST_REDIS not set")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { rdb.Close() })
	prefix := redisPrefix(t, rdb)

	tk := NewRedisTickets(rdb, prefix)
	ticket, err := tk.Issue(ctx, "att-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := tk.Redeem(ctx, ticket); err != nil || id != "att-1" {
		t.Fatalf("redeem: %q %v", id, err)
	}
	if _, err := tk.Redeem(ctx, ticket); err != ErrTicketInvalid {
		t.Fatalf("ticket reuse: %v", err)
	}

	codes := NewRedisCodes(rdb, prefix)
	email := "u@example.com"
	if ok, err := codes.Put(ctx, email, "111111", time.Minute, time.Minute); !ok || err != nil {
		t.Fatalf("put: %v %v", ok, err)
	}
	if ok, _ := codes.Put(ctx, email, "222222", time.Minute, time.Minute); ok {
		t.Fatal("resend throttle not applied")
	}
	if ok, _ := codes.Check(ctx, email, "000000", 3); ok {
		t.Fatal("wrong code accepted")
	}
	if ok, _ := codes.Check(ctx, email, "111111", 3); !ok {
		t.Fatal("right code rejected")
	}
	if ok, _ := codes.Check(ctx, email, "111111", 3); ok {
		t.Fatal("code reused")
	}

	email2 := "v@example.com"
	codes.Put(ctx, email2, "333333", time.Minute, time.Minute)
	for i := 0; i < 3; i++ {
		codes.Check(ctx, email2, "000000", 3)
	}
	if ok, _ := codes.Check(ctx, email2, "333333", 3); ok {
		t.Fatal("network accepted after max attempts")
	}
}

// TestRedisCodesAtomic: parallel wrong guesses must not exceed the attempt
// budgets (per network and per code), and a miss must neither recreate a
// destroyed code nor drop its TTL.
func TestRedisCodesAtomic(t *testing.T) {
	addr := os.Getenv("SECMAIL_TEST_REDIS")
	if addr == "" {
		t.Skip("SECMAIL_TEST_REDIS not set")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { rdb.Close() })
	prefix := redisPrefix(t, rdb)
	codes := NewRedisCodes(rdb, prefix)
	email := "w@example.com"
	key := prefix + ":otp:" + hashKey(email)

	if ok, err := codes.Put(ctx, email, "123456", time.Minute, time.Millisecond); !ok || err != nil {
		t.Fatalf("put: %v %v", ok, err)
	}
	codes.CheckFrom(ctx, email, "192.0.2.1", "000000", 5)
	if ttl := rdb.TTL(ctx, key).Val(); ttl <= 0 {
		t.Fatalf("TTL lost after a miss: %v", ttl)
	}

	// Parallel guesses from one network: exactly 5 are counted.
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes.CheckFrom(ctx, email, "198.51.100.1", "999999", 5)
		}()
	}
	wg.Wait()
	if n, _ := rdb.HGet(ctx, key, "total").Int(); n != 6 {
		t.Fatalf("total wrong guesses = %d, want 6 (1 + 5 from the flooding network)", n)
	}

	// Parallel guesses from many networks: the code dies at the total cap.
	for i := 0; i < 2*otpMaxCodeGuesses; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes.CheckFrom(ctx, email, "2001:db8:"+strconv.Itoa(i)+"::/64", "999999", 5)
		}()
	}
	wg.Wait()
	if n := rdb.Exists(ctx, key).Val(); n != 0 {
		t.Fatal("code survived (or was recreated after) the total guess budget")
	}
	if fa, _ := rdb.Get(ctx, prefix+":otp:fa:"+hashKey(email)).Int(); fa != otpMaxCodeGuesses {
		t.Fatalf("counted %d wrong guesses, want %d", fa, otpMaxCodeGuesses)
	}
	if ok, _ := codes.CheckFrom(ctx, email, "203.0.113.1", "123456", 5); ok {
		t.Fatal("right code accepted after the budget was exhausted")
	}
	if n := rdb.Exists(ctx, key).Val(); n != 0 {
		t.Fatal("check recreated a destroyed key")
	}
}

// Regression (redis store): the OTP failure lockout persists across resends.
func TestRedisCodesLockoutAcrossResends(t *testing.T) {
	addr := os.Getenv("SECMAIL_TEST_REDIS")
	if addr == "" {
		t.Skip("SECMAIL_TEST_REDIS not set")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { rdb.Close() })
	codes := NewRedisCodes(rdb, redisPrefix(t, rdb))
	email := "lock@example.com"
	put := func() {
		t.Helper()
		for i := 0; i < 50; i++ {
			if ok, err := codes.Put(ctx, email, "123456", time.Minute, time.Millisecond); err != nil {
				t.Fatal(err)
			} else if ok {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		t.Fatal("could not issue a code")
	}
	for i := 0; i < otpLockPerClient; i++ {
		put()
		codes.CheckFrom(ctx, email, "198.51.100.1", "000000", 3)
	}
	put()
	if ok, _ := codes.CheckFrom(ctx, email, "198.51.100.1", "123456", 3); ok {
		t.Fatal("locked-out client accepted")
	}
	if ok, _ := codes.CheckFrom(ctx, email, "203.0.113.5", "123456", 3); !ok {
		t.Fatal("other client must not be locked out")
	}
}

// Regression (M1, redis store): see TestOTPAddressLockdown. Also checks that
// the lockdown window slides and that issuing and guessing stay atomic under
// parallel requests.
func TestRedisCodesAddressLockdown(t *testing.T) {
	addr := os.Getenv("SECMAIL_TEST_REDIS")
	if addr == "" {
		t.Skip("SECMAIL_TEST_REDIS not set")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { rdb.Close() })
	codes := NewRedisCodes(rdb, redisPrefix(t, rdb))
	skip := func(email string) { rdb.Del(ctx, codes.prefix+"rl:"+hashKey(email)) }
	testOTPAddressLockdown(t, codes, skip)

	email := "par@example.com"
	fa := codes.prefix + "fa:" + hashKey(email)
	rdb.Set(ctx, fa, otpLockPerAddress, 2*time.Second)
	// Parallel issue requests: exactly one code, throttled for
	// otpLockedResendAfter.
	var wg sync.WaitGroup
	var mu sync.Mutex
	issued := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := codes.Put(ctx, email, "123456", time.Minute, time.Millisecond); ok {
				mu.Lock()
				issued++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if issued != 1 {
		t.Fatalf("issued %d codes in parallel, want 1", issued)
	}
	if ttl := rdb.PTTL(ctx, codes.prefix+"rl:"+hashKey(email)).Val(); ttl < otpLockedResendAfter-time.Minute {
		t.Fatalf("locked resend throttle = %v", ttl)
	}
	// Parallel wrong guesses from many networks: exactly 5 counted.
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes.CheckFrom(ctx, email, "2001:db8:"+strconv.Itoa(i)+"::/64", "999999", 5)
		}()
	}
	wg.Wait()
	if n, _ := rdb.Get(ctx, fa).Int(); n != otpLockPerAddress+5 {
		t.Fatalf("counted %d failures, want %d", n, otpLockPerAddress+5)
	}
	if rdb.Exists(ctx, codes.prefix+hashKey(email)).Val() != 0 {
		t.Fatal("locked code survived maxAttempts wrong guesses")
	}
	if ttl := rdb.TTL(ctx, fa).Val(); ttl < otpLockWindow-time.Minute {
		t.Fatalf("lockdown not extended by failures: TTL %v", ttl)
	}
}

// Regression (L2, redis store): see TestOTPWrongGuessesDoNotBurnCodeForOthers.
func TestRedisCodesWrongGuessesDoNotBurnCode(t *testing.T) {
	addr := os.Getenv("SECMAIL_TEST_REDIS")
	if addr == "" {
		t.Skip("SECMAIL_TEST_REDIS not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { rdb.Close() })
	codes := NewRedisCodes(rdb, redisPrefix(t, rdb))
	testOTPWrongGuessesDoNotBurnCode(t, codes, func(email string) {
		rdb.Del(context.Background(), codes.prefix+"rl:"+hashKey(email))
	})
}
